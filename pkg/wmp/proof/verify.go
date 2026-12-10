package proof

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

// ErrInvalid is wrapped by every error Verify returns for a proof that does
// not pass. A server answers such a request with 401.
var ErrInvalid = errors.New("proof: invalid proof")

// ErrCacheUnavailable is wrapped by the error Verify returns when the jti
// replay cache could not be consulted (WMP Core 4.4.8, replay cache: "a
// receiver whose cache is unavailable refuses the request with HTTP 503 and
// does not accept the proof unchecked"). A server answers it with 503, not
// 401: the proof is not wrong, the receiver cannot check it.
var ErrCacheUnavailable = errors.New("proof: replay cache unavailable")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Proof is a verified proof.
type Proof struct {
	Claims
	// Algorithm is the JWS "alg".
	Algorithm string
	// Chain is the verified "x5c" certificate chain, leaf first. Nil for a
	// "kid" proof.
	Chain []*x509.Certificate
	// KeyID is the "kid" header. Empty for an "x5c" proof.
	KeyID string
	// Key is the public key that verified the signature.
	Key crypto.PublicKey
	// AccessToken is the raw access token the request presented alongside
	// the proof (the RFC 9449 form): empty for the WMP form, and for an
	// RFC 9449 request that carries none. When it is set, the proof's "ath"
	// was verified to be its hash (RFC 9449 section 4.3 step 12). The
	// caller still validates the token itself, and that it is bound to this
	// key (the same step's second bullet).
	AccessToken string
}

// ReplayCache remembers proof identifiers for as long as a proof stays
// inside the clock-skew window. It is mandatory (WMP Core 4.4.8: a receiver
// MUST reject a jti it has already accepted): a Verifier without one
// refuses every proof, and a cache whose consultation fails refuses the
// request too (ErrCacheUnavailable, answered 503).
//
// The cache must live in the store shared by every instance that serves
// the session, so that a replay to another instance is detected; an entry
// is kept for twice the clock-skew tolerance (the verifier passes that
// expiry with each key).
type ReplayCache interface {
	// Seen records key until expires and reports whether it was already
	// recorded and has not expired. An error means the cache could not be
	// consulted — the caller refuses the request (503) and does not accept
	// the proof unchecked.
	Seen(key string, expires time.Time) (replayed bool, err error)
}

// Verifier checks proofs. The zero value refuses every proof: set Roots to
// accept "x5c" proofs and ResolveKey to accept "kid" proofs.
type Verifier struct {
	// Roots are the trust anchors of "x5c" chains. A proof with a chain is
	// refused when Roots is nil.
	//
	// Roots alone lets every anchor vouch for every identifier — the
	// deliberate stance a deployment states in its configuration and
	// documentation (WMP Core 8.2.2). Anchors, when set, replaces it with
	// the per-anchor rule: each anchor vouches only for the identifiers
	// its entries list, and one with no entries vouches for nothing.
	Roots *x509.CertPool
	// Anchors are the trust anchors of "x5c" chains, each with the
	// identifiers it may vouch for (WMP Core 8.2.2). Set for the
	// per-anchor rule; Roots is then ignored. The anchor that vouches for
	// a chain is the one whose root verifies it: the leaf's identifier
	// must be inside that anchor's entries.
	Anchors []Anchor
	// KeyUsages are the extended key usages a leaf certificate must allow.
	// Default: any.
	KeyUsages []x509.ExtKeyUsage
	// ResolveKey returns the public key of a "kid" (a DID Document key id).
	// A proof with a kid is refused when ResolveKey is nil.
	ResolveKey func(kid string) (crypto.PublicKey, error)
	// Algorithms are the accepted JWS algorithms, from the registry of
	// WMP Core section 5.4a. Default: DefaultAlgorithms, everything this
	// package implements. Set it to narrow what a deployment accepts; an
	// identifier that is not in it fails closed (section 5.4a).
	Algorithms []string
	// Skew is the clock-skew tolerance on "iat". Default DefaultSkew.
	Skew time.Duration
	// Replay detects a proof presented twice. Mandatory (WMP Core 4.4.8):
	// a nil cache refuses every proof — a receiver without a jti cache
	// cannot accept one unchecked.
	Replay ReplayCache
	// MaxChainLen bounds the length of an "x5c" chain (WMP Core 4.4.8:
	// the receiver MUST bound it; it accepts chains of up to
	// DefaultMaxChainLen certificates, leaf first, and MAY accept more by
	// raising this; a longer chain is refused as any failed check).
	// Zero means DefaultMaxChainLen.
	MaxChainLen int
	// Now returns the current time. Default time.Now.
	Now func() time.Time
}

// DefaultMaxChainLen is the "x5c" bound a receiver must at least accept
// (WMP Core 4.4.8, chain length): chains of up to 4 certificates.
const DefaultMaxChainLen = 4

// Expect is what a proof must be bound to.
type Expect struct {
	// Method is the method of the request the proof arrived on.
	Method string
	// URL is the URL the request was sent to, as the client saw it.
	URL string
	// SessionID is the session the request names. When it is empty and
	// NoSession is false the "sid" claim is not compared and the caller
	// MUST compare the returned Proof.SessionID itself.
	SessionID string
	// NoSession says the request names no session (wmp.session.create):
	// the proof must then carry no "sid".
	NoSession bool
	// AccessToken is the bearer token the request also carries. When set,
	// the proof must carry its hash in "ath"; when empty, a proof with an
	// "ath" is refused.
	AccessToken string
}

// Verify checks the compact JWS proof against want (WMP Core section 4.4.8,
// verification steps 1 to 5). The caller still matches the returned identity
// (the leaf certificate's SAN, or the key id) to the principal the session
// was created under.
func (v *Verifier) Verify(compact string, want Expect) (*Proof, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, invalid("not a three-segment compact JWS")
	}
	rawHeader, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("header encoding")
	}
	rawPayload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("payload encoding")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, invalid("signature encoding")
	}

	p, err := v.parseHeader(rawHeader)
	if err != nil {
		return nil, err
	}
	if err := verifySignature(p.Algorithm, p.Key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, err
	}
	if p.Claims, err = parseClaims(rawPayload); err != nil {
		return nil, err
	}

	if err := p.checkBinding(want); err != nil {
		return nil, err
	}

	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	skew := v.Skew
	if skew <= 0 {
		skew = DefaultSkew
	}
	issued := time.Unix(p.IssuedAt, 0)
	if issued.Before(now.Add(-skew)) || issued.After(now.Add(skew)) {
		return nil, invalid("iat outside the clock-skew tolerance")
	}
	if len(p.Chain) > 0 {
		max := v.MaxChainLen
		if max <= 0 {
			max = DefaultMaxChainLen
		}
		if len(p.Chain) > max {
			// The receiver bounds the chain (WMP Core 4.4.8, chain
			// length): longer than it accepts is a failed check.
			return nil, invalid("x5c chain of %d exceeds the bound of %d", len(p.Chain), max)
		}
		if err := v.verifyChain(p.Chain, now); err != nil {
			return nil, err
		}
	}
	// Last, so that only an otherwise valid proof consumes its jti. The
	// cache is mandatory (WMP Core 4.4.8): without one no proof passes,
	// and one that cannot be consulted refuses the request (503), the
	// proof unchecked.
	if v.Replay == nil {
		return nil, invalid("no jti replay cache configured")
	}
	replayed, err := v.Replay.Seen(p.SessionID+"\x00"+p.ID, issued.Add(2*skew))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCacheUnavailable, err)
	}
	if replayed {
		return nil, invalid("jti was already used")
	}
	return p, nil
}

// checkBinding checks that the claims name the session, the request and the
// access token of want.
func (p *Proof) checkBinding(want Expect) error {
	if want.NoSession && (want.SessionID != "" || p.SessionID != "") {
		return invalid("sid on a request that names no session")
	}
	if want.SessionID != "" && subtle.ConstantTimeCompare([]byte(p.SessionID), []byte(want.SessionID)) != 1 {
		return invalid("sid does not name this session")
	}
	if p.Method != want.Method {
		return invalid("htm does not match the request")
	}
	wantURL, err := normalizeURL(want.URL, true)
	if err != nil {
		return invalid("request URL: %v", err)
	}
	gotURL, err := normalizeURL(p.URL, false)
	if err != nil || gotURL != wantURL {
		return invalid("htu does not match the request")
	}
	if p.TokenHash != tokenHash(want.AccessToken) {
		return invalid("ath does not match the access token")
	}
	return nil
}

// VerifyRequest checks the proof of an HTTP request, in either wire form
// (see FromRequest): the WMP form, the proof alone in the Authorization
// header, or the RFC 9449 form, the proof in the DPoP header with the access
// token in Authorization. In the RFC 9449 form the proof must carry "ath",
// the hash of the presented token (section 4.3 step 12); the token itself is
// the caller's to validate, reachable as the returned Proof's AccessToken.
// url is the URL the client sent the request to; when it is empty it is
// taken from r (see RequestURL), which is only right when no proxy rewrites
// the request. When sessionID is empty the "sid" claim is not compared: the
// caller MUST compare the returned Proof.SessionID with the session the
// request names (none for a wmp.session.create).
func (v *Verifier) VerifyRequest(r *http.Request, url, sessionID string) (*Proof, error) {
	compact, token, ok := FromRequest(r)
	if !ok {
		return nil, invalid("no proof in the request")
	}
	if url == "" {
		url = RequestURL(r)
	}
	p, err := v.Verify(compact, Expect{Method: r.Method, URL: url, SessionID: sessionID, AccessToken: token})
	if err != nil {
		return nil, err
	}
	p.AccessToken = token
	return p, nil
}

// RequestURL returns the URL of a server request as seen by this process:
// https when the connection is TLS, the Host header and the path.
func RequestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.EscapedPath()
}

// DefaultAlgorithms is what a Verifier accepts when its Algorithms is nil:
// every identifier of the registry of WMP Core section 5.4a this package
// implements — the ECDSA NIST family, both Edwards curves and the three
// ML-DSA parameter sets. Identifiers the registry lists but this package
// does not implement (ES256K, the Brainpool and RSA families) fail closed
// here, as section 5.4a requires of an implementation: "it MUST refuse
// what it does not support, MUST NOT silently fall back".
var DefaultAlgorithms = []string{
	AlgES256, AlgES384, AlgES512,
	AlgEdDSA, AlgEd448,
	AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
}

func (v *Verifier) allows(alg string) bool {
	algs := v.Algorithms
	if algs == nil {
		algs = DefaultAlgorithms
	}
	for _, a := range algs {
		if a == alg {
			return true
		}
	}
	return false
}

// parseHeader checks the protected header and returns the proof with its
// key material filled in.
func (v *Verifier) parseHeader(raw []byte) (*Proof, error) {
	members, err := object(raw)
	if err != nil {
		return nil, invalid("header is not a JSON object")
	}
	alg, err := stringMember(members, "alg")
	if err != nil {
		return nil, err
	}
	typ, err := stringMember(members, "typ")
	if err != nil {
		return nil, err
	}
	if typ != Type {
		return nil, invalid("typ is not %s", Type)
	}
	if !v.allows(alg) {
		return nil, invalid("algorithm %q is not accepted", alg)
	}
	if _, ok := members["crit"]; ok {
		return nil, invalid("crit is not supported")
	}
	p := &Proof{Algorithm: alg}
	_, hasChain := members["x5c"]
	_, hasKid := members["kid"]
	switch {
	case hasChain == hasKid:
		return nil, invalid("exactly one of x5c and kid is required")
	case hasChain:
		if p.Chain, err = parseChain(members["x5c"]); err != nil {
			return nil, err
		}
		if v.Roots == nil && len(v.Anchors) == 0 {
			// No verifier configured for the type means refuse (WMP Core
			// 8.2.1): an x5c proof with no anchors configured to vouch.
			return nil, invalid("x5c proofs are not accepted")
		}
		p.Key = p.Chain[0].PublicKey
	default:
		if p.KeyID, err = stringMember(members, "kid"); err != nil {
			return nil, err
		}
		if v.ResolveKey == nil {
			return nil, invalid("kid proofs are not accepted")
		}
		if p.Key, err = v.ResolveKey(p.KeyID); err != nil || p.Key == nil {
			return nil, invalid("kid does not resolve")
		}
	}
	return p, nil
}

func parseChain(raw json.RawMessage) ([]*x509.Certificate, error) {
	var entries []json.RawMessage
	if isNull(raw) || json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return nil, invalid("x5c is not a non-empty array")
	}
	chain := make([]*x509.Certificate, len(entries))
	for i, e := range entries {
		var s string
		if isNull(e) || json.Unmarshal(e, &s) != nil {
			return nil, invalid("x5c entry is not a string")
		}
		der, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return nil, invalid("x5c entry encoding")
		}
		if chain[i], err = x509.ParseCertificate(der); err != nil {
			return nil, invalid("x5c entry is not a certificate")
		}
	}
	return chain, nil
}

func (v *Verifier) verifyChain(chain []*x509.Certificate, now time.Time) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	usages := v.KeyUsages
	if usages == nil {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	if len(v.Anchors) > 0 {
		// The per-anchor rule of WMP Core 8.2.2: the anchor that vouches
		// for the chain is the one whose root verifies it, and the leaf's
		// identifier must be inside that anchor's entries. An anchor with
		// no entries vouches for nothing.
		var lastErr error
		for _, a := range v.Anchors {
			verified, err := chain[0].Verify(x509.VerifyOptions{
				Roots: a.Roots, Intermediates: inter, CurrentTime: now, KeyUsages: usages,
			})
			if err != nil {
				lastErr = err
				continue
			}
			// The anchor that vouches: its entries admit the leaf's
			// identifiers (8.2.2).
			leaf := identifiersOf(chain[0])
			if len(leaf) == 0 {
				return invalid("the leaf certificate names no identifier")
			}
			for _, id := range leaf {
				if !a.Identifiers.VouchesFor(id) {
					return invalid("identifier %q is outside what its anchor may vouch for", id)
				}
			}
			_ = verified
			return nil
		}
		return invalid("certificate chain: %v", lastErr)
	}
	if _, err := chain[0].Verify(x509.VerifyOptions{
		Roots: v.Roots, Intermediates: inter, CurrentTime: now, KeyUsages: usages,
	}); err != nil {
		return invalid("certificate chain: %v", err)
	}
	return nil
}

// identifiersOf returns the WMP participant identifiers a certificate's
// subject alternative names spell: DNS names as x509:san:dns:<name> (the
// form WMP Core 7.4 and 8.2.2's DNS entries share), and URIs as
// x509:san:uri:<uri>.
func identifiersOf(cert *x509.Certificate) []string {
	var out []string
	for _, dns := range cert.DNSNames {
		out = append(out, "x509:san:dns:"+dns)
	}
	for _, uri := range cert.URIs {
		out = append(out, "x509:san:uri:"+uri.String())
	}
	return out
}

func parseClaims(raw []byte) (Claims, error) {
	var c Claims
	members, err := object(raw)
	if err != nil {
		return c, invalid("payload is not a JSON object")
	}
	if c.Method, err = stringMember(members, "htm"); err != nil {
		return c, err
	}
	if c.URL, err = stringMember(members, "htu"); err != nil {
		return c, err
	}
	if c.ID, err = stringMember(members, "jti"); err != nil {
		return c, err
	}
	// "sid" is omitted on a wmp.session.create; when present it is a
	// non-empty string.
	if _, ok := members["sid"]; ok {
		if c.SessionID, err = stringMember(members, "sid"); err != nil {
			return c, err
		}
	}
	if _, ok := members["ath"]; ok {
		if c.TokenHash, err = stringMember(members, "ath"); err != nil {
			return c, err
		}
	}
	iat, ok := members["iat"]
	if !ok {
		return c, invalid("iat is missing")
	}
	dec := json.NewDecoder(bytes.NewReader(iat))
	dec.UseNumber()
	var n json.Number
	// A quoted number decodes into a json.Number too: refuse it by its first byte.
	if trimmed := bytes.TrimSpace(iat); isNull(iat) || len(trimmed) == 0 || trimmed[0] == '"' || dec.Decode(&n) != nil {
		return c, invalid("iat is not a number")
	}
	if c.IssuedAt, err = n.Int64(); err != nil {
		return c, invalid("iat is not an integer")
	}
	return c, nil
}

// object decodes a JSON object, refusing a member name that appears twice.
func object(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := tok.(string)
		if _, dup := out[name]; dup {
			return nil, errors.New("duplicate member")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[name] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	// Nothing but white space may follow the object.
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return out, nil
}

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

// stringMember returns a required, non-empty string member.
func stringMember(members map[string]json.RawMessage, name string) (string, error) {
	raw, ok := members[name]
	var s string
	if !ok || isNull(raw) || json.Unmarshal(raw, &s) != nil || s == "" {
		return "", invalid("%s is not a non-empty string", name)
	}
	return s, nil
}

// verifySignature checks a JWS signature over input. The algorithm must be
// the one the key fits (algorithmFor), which binds alg to the key's type,
// curve or parameter set — the Go form of the alg↔kty↔crv binding of
// RFC 8037 section 3.1.2 and RFC 9964 sections 3 and 5. An ECDSA
// signature is the fixed-width R||S form of RFC 7518 section 3.4; every
// other algorithm signs the input itself. A signature that does not
// verify is an ErrInvalid.
func verifySignature(alg string, key crypto.PublicKey, input, sig []byte) error {
	want, err := algorithmFor(key)
	if err != nil || want != alg {
		return invalid("key does not fit algorithm %s", alg)
	}
	switch k := key.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, input, sig) {
			return invalid("signature")
		}
	case ed448.PublicKey:
		// Pure Ed448 over the input, empty context (RFC 8037 section
		// 3.1.2, whose verification takes the JWS signing input as the
		// message). ed448.Verify also reports a signature of the wrong
		// length instead of treating it as one that fails.
		if err := ed448.Verify(k, input, sig); err != nil {
			return invalid("signature")
		}
	case *mldsa.PublicKey:
		// Pure ML-DSA, ctx the empty string (RFC 9964 section 5: "The
		// ctx parameter MUST be the empty string"). The signature length
		// is the parameter set's — 2,420, 3,309 or 4,627 bytes (FIPS 204
		// Table 2) — so the check owns no fixed-size buffer, as the
		// registry of WMP Core section 5.4a demands.
		if err := mldsa.Verify(k, input, sig, nil); err != nil {
			return invalid("signature")
		}
	case *ecdsa.PublicKey:
		h, size := ecParams(alg)
		if len(sig) != 2*size {
			return invalid("signature length")
		}
		hh := newHash(h)
		hh.Write(input)
		if !ecdsa.Verify(k, hh.Sum(nil), bigFromBytes(sig[:size]), bigFromBytes(sig[size:])) {
			return invalid("signature")
		}
	}
	return nil
}

func parseECDSASignature(der []byte) (r, s *big.Int, err error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
		return nil, nil, errors.New("proof: malformed ECDSA signature")
	}
	return sig.R, sig.S, nil
}

// normalizeURL returns the "htu" form of raw: scheme and host in lower case,
// the default port removed, an empty path as "/". With strip the query and
// fragment are dropped; without it a URL that carries either is refused.
func normalizeURL(raw string, strip bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("proof: malformed URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "https" && scheme != "http") || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", errors.New("proof: not an absolute http(s) URL")
	}
	if !strip && (u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#")) {
		return "", errors.New("proof: htu carries a query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

type memoryReplay struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	now   func() time.Time
	sweep time.Time // when expired entries are next removed
}

// replaySweepInterval bounds how often the cache is scanned for expired
// entries, so that a lookup does not pay for the whole cache.
const replaySweepInterval = time.Second

// NewMemoryReplayCache returns an in-process ReplayCache. A deployment with
// several instances needs a shared one.
func NewMemoryReplayCache() ReplayCache {
	return &memoryReplay{seen: map[string]time.Time{}, now: time.Now}
}

func (m *memoryReplay) Seen(key string, expires time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if !now.Before(m.sweep) {
		for k, exp := range m.seen {
			if !exp.After(now) {
				delete(m.seen, k)
			}
		}
		m.sweep = now.Add(replaySweepInterval)
	}
	if exp, ok := m.seen[key]; ok && exp.After(now) {
		return true, nil
	}
	m.seen[key] = expires
	return false, nil
}

// VerifySignature checks a JWS signature over input under the rules
// verifySignature documents: alg must be the algorithm the key fits, and an
// ECDSA signature the fixed-width R||S form of RFC 7518 section 3.4. A
// signature that does not verify is an ErrInvalid.
func VerifySignature(alg string, key crypto.PublicKey, input, sig []byte) error {
	return verifySignature(alg, key, input, sig)
}
