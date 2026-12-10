package httpsse

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
	"github.com/sirosfoundation/go-wmp/pkg/wmp/proof"
)

type proofPKI struct {
	roots *x509.CertPool
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
}

func newProofPKI(t *testing.T) *proofPKI {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &proofPKI{roots: pool, ca: ca, key: key}
}

// wallet returns a Creator whose leaf certificate names san.
func (p *proofPKI) wallet(t *testing.T, san string) *proof.Creator {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(san)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "wallet"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	signer, _ := proof.NewSigner(key)
	return &proof.Creator{Signer: signer, Chain: []*x509.Certificate{leaf, p.ca}}
}

// The create is authenticated as "Bearer <san>" and the proofs as the SAN of
// the leaf, so a wallet's proofs act on the sessions its bearer created.
func newProofFixture(t *testing.T) (*securedFixture, *proofPKI) {
	t.Helper()
	pki := newProofPKI(t)
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		cfg.Proof = &ProofConfig{
			Verifier: &proof.Verifier{Roots: pki.roots, Replay: proof.NewMemoryReplayCache()},
			Principal: func(p *proof.Proof) (wmp.Principal, error) {
				if len(p.Chain) == 0 || len(p.Chain[0].URIs) != 1 {
					return wmp.Principal{}, errors.New("no identity")
				}
				return wmp.Principal{Subject: p.Chain[0].URIs[0].String()}, nil
			},
		}
	})
	return f, pki
}

func (f *securedFixture) proofFor(c *proof.Creator, method, path, sid string) string {
	f.t.Helper()
	p, err := c.Proof(proof.Request{Method: method, URL: f.ts.URL + path, SessionID: sid})
	if err != nil {
		f.t.Fatal(err)
	}
	return "DPoP " + p
}

// pingBody is a request the session's handler answers "method not found":
// that answer shows the request was admitted to the session.
func pingBody(sid string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "id": "p1", "method": wmp.MethodCapabilityList,
		"params": map[string]any{"wmp": map[string]any{"version": wmp.Version, "sender": "x", "session_id": sid}},
	}
}

func TestProofRequiredOnSessionRequests(t *testing.T) {
	f, pki := newProofFixture(t)
	const alice = "https://alice.example.com"
	wallet := pki.wallet(t, alice)
	id, _ := f.create("Bearer " + alice)

	if r := f.post(f.proofFor(wallet, "POST", "", id), nil, pingBody(id)); r.Status != http.StatusOK || rpcCode(r) != wmp.ErrMethodNotFound {
		t.Fatalf("valid proof: %d %s", r.Status, r.Raw)
	}
	// The bearer that created the session does not act on it without a proof.
	if r := f.post("Bearer "+alice, nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("no proof: %d %s", r.Status, r.Raw)
	}
	if r := f.post("", nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("no credential: %d", r.Status)
	}
}

func TestProofMustNameTheSessionMethodAndURL(t *testing.T) {
	f, pki := newProofFixture(t)
	const alice = "https://alice.example.com"
	wallet := pki.wallet(t, alice)
	id, _ := f.create("Bearer " + alice)
	other, _ := f.create("Bearer " + alice)

	for name, auth := range map[string]string{
		"another session": f.proofFor(wallet, "POST", "", other),
		"another method":  f.proofFor(wallet, "GET", "", id),
		"another url":     f.proofFor(wallet, "POST", "/events", id),
		"garbage":         "DPoP a.b.c",
	} {
		if r := f.post(auth, nil, pingBody(id)); r.Status != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", name, r.Status, r.Raw)
		}
	}
	// An untrusted chain.
	stranger := newProofPKI(t).wallet(t, alice)
	if r := f.post(f.proofFor(stranger, "POST", "", id), nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Errorf("untrusted chain: %d", r.Status)
	}
}

// A wmp.session.create is authenticated by a proof without a sid: the
// session belongs to the proof's identity and its later proofs act on it.
func TestProofWithoutSidCreatesASession(t *testing.T) {
	f, pki := newProofFixture(t)
	wallet := pki.wallet(t, "https://alice.example.com")
	r := f.post(f.proofFor(wallet, "POST", "", ""), nil, createBody("c1"))
	res, _ := r.Body["result"].(map[string]any)
	if res == nil {
		t.Fatalf("create: %d %s", r.Status, r.Raw)
	}
	id, _ := res["wmp"].(map[string]any)["session_id"].(string)
	if r := f.post(f.proofFor(wallet, "POST", "", id), nil, pingBody(id)); r.Status != http.StatusOK || rpcCode(r) != wmp.ErrMethodNotFound {
		t.Fatalf("own session: %d %s", r.Status, r.Raw)
	}
	// The proof without a sid does not act on the session.
	if r := f.post(f.proofFor(wallet, "POST", "", ""), nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("sid-less proof on a session: %d %s", r.Status, r.Raw)
	}
}

// A proof that names a session does not create one.
func TestProofWithSidDoesNotCreateASession(t *testing.T) {
	f, pki := newProofFixture(t)
	wallet := pki.wallet(t, "https://alice.example.com")
	count := func() int { l, _ := f.store.List(); return len(l) }
	before := count()
	if r := f.post(f.proofFor(wallet, "POST", "", "ses-made-up"), nil, createBody("c1")); r.Status != http.StatusUnauthorized {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	if got := count(); got != before {
		t.Fatalf("sessions: %d, want %d", got, before)
	}
}

// The Principal callback decides who may create a session with a proof.
func TestProofCreateIsRefusedByThePrincipalCallback(t *testing.T) {
	pki := newProofPKI(t)
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		cfg.Proof = &ProofConfig{
			Verifier:  &proof.Verifier{Roots: pki.roots, Replay: proof.NewMemoryReplayCache()},
			Principal: func(*proof.Proof) (wmp.Principal, error) { return wmp.Principal{}, errors.New("not welcome") },
		}
	})
	wallet := pki.wallet(t, "https://alice.example.com")
	if r := f.post(f.proofFor(wallet, "POST", "", ""), nil, createBody("c1")); r.Status != http.StatusUnauthorized {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
}

func TestProofIsSingleUse(t *testing.T) {
	f, pki := newProofFixture(t)
	const alice = "https://alice.example.com"
	id, _ := f.create("Bearer " + alice)
	auth := f.proofFor(pki.wallet(t, alice), "POST", "", id)
	if r := f.post(auth, nil, pingBody(id)); r.Status != http.StatusOK || rpcCode(r) != wmp.ErrMethodNotFound {
		t.Fatalf("first use: %d", r.Status)
	}
	if r := f.post(auth, nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("replay: %d", r.Status)
	}
}

func TestProofOfAnotherIdentityFindsNoSession(t *testing.T) {
	f, pki := newProofFixture(t)
	id, _ := f.create("Bearer https://alice.example.com")
	mallory := pki.wallet(t, "https://mallory.example.com")
	r := f.post(f.proofFor(mallory, "POST", "", id), nil, pingBody(id))
	if r.Status != http.StatusOK || rpcCode(r) != wmp.ErrSessionNotFound {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
}

func TestProofOnTheEventStream(t *testing.T) {
	f, pki := newProofFixture(t)
	const alice = "https://alice.example.com"
	wallet := pki.wallet(t, alice)
	id, _ := f.create("Bearer " + alice)

	if resp := f.get("Bearer "+alice, "session_id="+id, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no proof: %d", resp.StatusCode)
	}
	if resp := f.get(f.proofFor(wallet, "GET", "/events", "ses-other"), "session_id="+id, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("another session: %d", resp.StatusCode)
	}
	if resp := f.get(f.proofFor(wallet, "GET", "/events", id), "session_id="+id, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("valid proof: %d", resp.StatusCode)
	}
}

func TestProofURLOverride(t *testing.T) {
	pki := newProofPKI(t)
	const alice = "https://alice.example.com"
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		cfg.Proof = &ProofConfig{
			Verifier:  &proof.Verifier{Roots: pki.roots, Replay: proof.NewMemoryReplayCache()},
			Principal: func(*proof.Proof) (wmp.Principal, error) { return wmp.Principal{Subject: alice}, nil },
			URL:       func(r *http.Request) string { return "https://relay.example.com/wmp" },
		}
	})
	wallet := pki.wallet(t, alice)
	id, _ := f.create("Bearer " + alice)
	p, _ := wallet.Proof(proof.Request{Method: "POST", URL: "https://relay.example.com/wmp", SessionID: id})
	if r := f.post("DPoP "+p, nil, pingBody(id)); r.Status != http.StatusOK || rpcCode(r) != wmp.ErrMethodNotFound {
		t.Fatalf("public url: %d %s", r.Status, r.Raw)
	}
	if r := f.post(f.proofFor(wallet, "POST", "", id), nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("internal url: %d", r.Status)
	}
}

func TestProofConfigWithoutVerifierFailsClosed(t *testing.T) {
	pki := newProofPKI(t)
	const alice = "https://alice.example.com"
	f := newSecuredFixture(t, func(cfg *ServerConfig) { cfg.Proof = &ProofConfig{} })
	id, _ := f.create("Bearer " + alice)
	if r := f.post(f.proofFor(pki.wallet(t, alice), "POST", "", id), nil, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("%d", r.Status)
	}
}

// The RFC 9449 form on the secured server (WMP Core 4.4.8's "when a bearer
// token is also present"): the proof in the DPoP header, the access token in
// Authorization, and the proof's "ath" the hash of the token (RFC 9449
// section 4.3 step 12). The Principal callback sees the token.
func TestProofWithAccessToken(t *testing.T) {
	pki := newProofPKI(t)
	const alice = "https://alice.example.com"
	var tokenSeen string
	f := newSecuredFixture(t, func(cfg *ServerConfig) {
		cfg.Proof = &ProofConfig{
			Verifier: &proof.Verifier{Roots: pki.roots, Replay: proof.NewMemoryReplayCache()},
			Principal: func(p *proof.Proof) (wmp.Principal, error) {
				tokenSeen = p.AccessToken
				if len(p.Chain) == 0 || len(p.Chain[0].URIs) != 1 {
					return wmp.Principal{}, errors.New("no identity")
				}
				return wmp.Principal{Subject: p.Chain[0].URIs[0].String()}, nil
			},
		}
	})
	wallet := pki.wallet(t, alice)
	id, _ := f.create("Bearer " + alice)

	const token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
	p, err := wallet.Proof(proof.Request{Method: "POST", URL: f.ts.URL, SessionID: id, AccessToken: token})
	if err != nil {
		t.Fatal(err)
	}
	if r := f.post("DPoP "+token, map[string]string{"DPoP": p}, pingBody(id)); r.Status != http.StatusOK || rpcCode(r) != wmp.ErrMethodNotFound {
		t.Fatalf("rfc 9449 form: %d %s", r.Status, r.Raw)
	}
	if tokenSeen != token {
		t.Fatalf("the Principal callback saw the token %q", tokenSeen)
	}
	// A token the proof's ath does not name is refused (step 12).
	if r := f.post("DPoP another-token", map[string]string{"DPoP": p}, pingBody(id)); r.Status != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d %s", r.Status, r.Raw)
	}
}

// WithAccessToken makes the client send the RFC 9449 form: the proof in the
// DPoP header, the access token in Authorization, and the proof's "ath" the
// hash of the token.
func TestClientTransportSendsTokenForm(t *testing.T) {
	var gotAuth, gotDpop string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotDpop = r.Header.Get("DPoP")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"c1","result":{}}`))
	}))
	defer srv.Close()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := proof.NewSigner(key)
	tr, err := NewClientTransport(srv.URL,
		WithInsecure(true),
		WithProof(&proof.Creator{Signer: signer, KeyID: "did:key:z6MkTest#z6MkTest"}),
		WithAccessToken(func(string) string { return "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU" }))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, _ := json.Marshal(createBody("c1"))
	if err := tr.WriteMessage(ctx, b); err != nil {
		t.Fatal(err)
	}

	const token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
	if gotAuth != "DPoP "+token {
		t.Fatalf("Authorization %q", gotAuth)
	}
	parts := strings.Split(gotDpop, ".")
	if len(parts) != 3 {
		t.Fatalf("DPoP header %q", gotDpop)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(token))
	if claims["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatalf("ath %v", claims["ath"])
	}
}

// The client transport proves the create (without a sid), each request that
// names a session and the event stream. No other credential is configured.
func TestClientTransportSendsProofs(t *testing.T) {
	f, pki := newProofFixture(t)
	const alice = "https://alice.example.com"
	tr, err := NewClientTransport(f.ts.URL,
		WithInsecure(true),
		WithProof(pki.wallet(t, alice)))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	roundTrip := func(body map[string]any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		if err := tr.WriteMessage(ctx, b); err != nil {
			t.Fatal(err)
		}
		raw, err := tr.ReadMessage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(bytes.NewReader(raw)).Decode(&out)
		return out
	}
	created := roundTrip(createBody("c1"))
	res, _ := created["result"].(map[string]any)
	if res == nil {
		t.Fatalf("create: %v", created)
	}
	id, _ := res["wmp"].(map[string]any)["session_id"].(string)
	if pong := roundTrip(pingBody(id)); pong["error"].(map[string]any)["code"] != float64(wmp.ErrMethodNotFound) {
		t.Fatalf("ping: %v", pong)
	}
	if err := tr.ConnectSSE(ctx, id); err != nil {
		t.Fatalf("event stream: %v", err)
	}
}
