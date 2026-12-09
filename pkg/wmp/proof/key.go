// The JWK key forms of the registry of WMP Core section 5.4a. A proof
// names its key by the "x5c" chain or the "kid" of WMP Core section 4.4.8;
// where a key arrives or travels as a JWK — a DID Document's
// publicKeyJwk behind a "kid", the "cnf.jkt" an access token binds to —
// each key type has its form: OKP for Ed25519 and Ed448 keys ("kty" "OKP",
// "crv" "Ed25519" or "Ed448", the public key in "x", RFC 8037 section 2)
// and AKP for ML-DSA keys ("kty" "AKP", "alg" REQUIRED — the parameter set,
// one of "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" — and the raw public key in
// "pub", RFC 9964 section 3). The conversions are go-cryptoutil's
// (v0.9.0); this package only refuses what a proof key must not carry and
// does not reimplement them.

package proof

import (
	"crypto"
	"fmt"

	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
)

// jwkPrivateMembers are the JWK members that carry private material. A JWK
// that carries one is not a public key: "d" MUST NOT be present for a
// public OKP key (RFC 8037 section 2) nor for a public EC key
// (RFC 7518 section 6.2.2), "priv" MUST NOT be present in an AKP public
// key (RFC 9964 section 3), and the RSA private parameters are private
// (RFC 7518 sections 6.3.2 and 6.3.3).
var jwkPrivateMembers = []string{"d", "dp", "dq", "oth", "p", "priv", "q", "qi"}

// PublicKeyJWK returns the public JWK of pub: the members its thumbprint
// covers, in the form its key type defines (RFC 8037 section 2 for OKP,
// RFC 9964 section 3 for AKP, RFC 7518 section 6 for EC and RSA).
func PublicKeyJWK(pub crypto.PublicKey) (map[string]any, error) {
	members, err := cryptoutil.PublicKeyToJWK(pub)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(members))
	for m, v := range members {
		out[m] = v
	}
	return out, nil
}

// ParsePublicKeyJWK parses the public key of jwk. It accepts the forms
// PublicKeyJWK produces — EC, RSA, OKP with "crv" "Ed25519" or "Ed448", and
// AKP — and refuses a JWK that carries private material: the key a proof
// is checked with must never be handed in with its private half. An OKP
// JWK with "crv" "Ed448" is parsed by go-cryptoutil/ed448, which checks
// that the curve is Ed448 and not one of OKP's other curves.
func ParsePublicKeyJWK(jwk map[string]any) (crypto.PublicKey, error) {
	for _, m := range jwkPrivateMembers {
		if jwk[m] != nil {
			return nil, fmt.Errorf("proof: JWK carries the private member %q", m)
		}
	}
	kty, _ := jwk["kty"].(string)
	if kty == "OKP" {
		if crv, _ := jwk["crv"].(string); crv == ed448.JWKCurveName {
			return ed448.ParseJWK(jwk)
		}
	}
	key, err := cryptoutil.ParsePublicKeyJWK(jwk)
	if err != nil {
		return nil, fmt.Errorf("proof: invalid JWK: %w", err)
	}
	return key, nil
}

// JWKThumbprint returns the base64url SHA-256 RFC 7638 thumbprint of jwk:
// the hash of its required members, lexicographically ordered. OKP covers
// "crv", "kty", "x" (RFC 8037 section 2) and AKP covers "alg", "kty",
// "pub" (RFC 9964 section 6) — a JWK that misses one has no thumbprint at
// all, never one over the members that remain.
func JWKThumbprint(jwk map[string]any) (string, error) {
	thumbprint, err := cryptoutil.JWKThumbprint(jwk)
	if err != nil {
		return "", fmt.Errorf("proof: no JWK thumbprint: %w", err)
	}
	return thumbprint, nil
}
