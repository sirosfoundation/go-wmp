package proof

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

// The RFC 9964 section 5 sizes of the ML-DSA parameter sets, in bytes:
// public key, then signature. A JWK member of any other length is not a
// key of the set its "alg" names.
var mldsaSizes = map[string]struct{ pub, sig int }{
	AlgMLDSA44: {1312, 2420},
	AlgMLDSA65: {1952, 3309},
	AlgMLDSA87: {2592, 4627},
}

// TestPublicKeyJWKForms pins the JWK each proof key encodes to: OKP with
// "crv" "Ed448" for an Ed448 key (RFC 8037 section 2) and AKP with the
// parameter set in "alg" and the raw public key in "pub" for ML-DSA
// (RFC 9964 section 3), sizes per the set.
func TestPublicKeyJWKForms(t *testing.T) {
	_, edPriv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := PublicKeyJWK(edPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	wantOKPJWK(t, jwk, "Ed448", ed448.PublicKeySize)

	for alg := range mldsaSizes {
		t.Run(alg, func(t *testing.T) {
			priv, err := mldsa.GenerateKey(mldsaParameters(alg))
			if err != nil {
				t.Fatal(err)
			}
			jwk, err := PublicKeyJWK(priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			wantAKPJWK(t, jwk, alg)
		})
	}
}

// wantOKPJWK pins the members an OKP JWK carries (RFC 8037 section 2):
// the curve in "crv" and the raw public key of size bytes in "x".
func wantOKPJWK(t *testing.T, jwk map[string]any, crv string, size int) {
	t.Helper()
	if jwk["kty"] != "OKP" || jwk["crv"] != crv {
		t.Fatalf("%s JWK %v", crv, jwk)
	}
	if x, _ := jwk["x"].(string); len(mustB64(t, x)) != size {
		t.Fatalf("%s x is not the %d-byte raw key", crv, size)
	}
}

// wantAKPJWK pins the members an AKP JWK carries (RFC 9964 section 3):
// the parameter set in "alg" and the raw public key of the set's size in
// "pub" (RFC 9964 section 5).
func wantAKPJWK(t *testing.T, jwk map[string]any, alg string) {
	t.Helper()
	if jwk["kty"] != "AKP" || jwk["alg"] != alg {
		t.Fatalf("%s JWK %v", alg, jwk)
	}
	if pub, _ := jwk["pub"].(string); len(mustB64(t, pub)) != mldsaSizes[alg].pub {
		t.Fatalf("%s pub is %d bytes, want %d (RFC 9964 section 5)", alg, len(mustB64(t, pub)), mldsaSizes[alg].pub)
	}
}

// TestPublicKeyJWKKeepsTheEstablishedForms pins that the forms the proof
// surface already carried — EC and Ed25519 OKP — are unchanged.
func TestPublicKeyJWKKeepsTheEstablishedForms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := PublicKeyJWK(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk["x"] == "" || jwk["y"] == "" {
		t.Fatalf("EC JWK %v", jwk)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwk, err = PublicKeyJWK(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || jwk["x"] == "" {
		t.Fatalf("Ed25519 JWK %v", jwk)
	}
}

// TestParsePublicKeyJWKRoundTrips every form through the key that the
// published vectors already pinned: the parsed key must be the same key
// PublicKeyJWK encoded.
func TestParsePublicKeyJWKRoundTrips(t *testing.T) {
	_, edPriv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]any{
		"Ed448":  edPriv.Public(),
		"ML-DSA": mldsaPriv.Public(),
	} {
		t.Run(name, func(t *testing.T) {
			jwk, err := PublicKeyJWK(pub)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParsePublicKeyJWK(jwk)
			if err != nil {
				t.Fatal(err)
			}
			if k, ok := parsed.(interface{ Equal(crypto.PublicKey) bool }); !ok || !k.Equal(pub) {
				t.Fatalf("parsed %T, want the key the JWK encoded", parsed)
			}
		})
	}
}

// TestParsePublicKeyJWKRefuses pins the fail-closed rules of the JWK parse:
// private material must never reach a proof's public key, and every member
// that names the key's form must be present and well formed.
func TestParsePublicKeyJWKRefuses(t *testing.T) {
	cases := map[string]map[string]any{
		"a private Ed25519 key": {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"},
		"a private ML-DSA key":  {"kty": "AKP", "alg": AlgMLDSA44, "pub": "cHJ1dmF0ZQ", "priv": "cHJpdmF0ZQ"},
		"an AKP key without alg (RFC 9964 section 3 requires it)": {"kty": "AKP", "pub": "cHVi"},
		"an OKP key of an agreement curve":                        {"kty": "OKP", "crv": "X25519", "x": "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"},
		"an OKP key without a curve":                              {"kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
		"an Ed448 key of the wrong size":                          {"kty": "OKP", "crv": "Ed448", "x": "c2hvcnQ"},
		"a symmetric key":                                         {"kty": "oct", "k": "c2VjcmV0"},
		"no key type at all":                                      {"crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
		"a JWK whose pub is not base64url":                        {"kty": "AKP", "alg": AlgMLDSA44, "pub": "not base64url!"},
	}
	for name, jwk := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePublicKeyJWK(jwk); err == nil {
				t.Fatal("the JWK was accepted")
			}
		})
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatalf("malformed base64url in a JWK member: %v", err)
	}
	return b
}

// mldsaParameters maps a JWS algorithm to its parameter set; the alg names
// the set (RFC 9964 section 3).
func mldsaParameters(alg string) mldsa.Parameters {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44()
	case AlgMLDSA65:
		return mldsa.MLDSA65()
	}
	return mldsa.MLDSA87()
}

// TestMLDSAProofCarriesTheParameterSetSignatureSize pins the registry's
// no-fixed-size-buffer rule (WMP Core section 5.4a) where it bites: an
// ML-DSA-87 proof's signature is 4,627 bytes, many multiples of an
// ES256 one, and the compact JWS carries it whole.
func TestMLDSAProofCarriesTheParameterSetSignatureSize(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	c := &Creator{Signer: signer, KeyID: "did:web:wallet.example.com#mldsa87", Now: fixedNow}
	compact, err := c.Proof(Request{Method: "POST", URL: "https://relay.example.com/wmp", SessionID: "ses-a1b2c3d4"})
	if err != nil {
		t.Fatal(err)
	}
	parts := splitCompact(t, compact)
	sig := mustB64(t, parts[2])
	if len(sig) != mldsaSizes[AlgMLDSA87].sig {
		t.Fatalf("signature is %d bytes, want the %d of ML-DSA-87", len(sig), mldsaSizes[AlgMLDSA87].sig)
	}
}

func splitCompact(t *testing.T, compact string) [3]string {
	t.Helper()
	var out [3]string
	i, start := 0, 0
	for j := 0; j < len(compact); j++ {
		if compact[j] == '.' {
			if i == 2 {
				t.Fatal("not a three-segment compact JWS")
			}
			out[i], i, start = compact[start:j], i+1, j+1
		}
	}
	if i != 2 {
		t.Fatal("not a three-segment compact JWS")
	}
	out[2] = compact[start:]
	return out
}
