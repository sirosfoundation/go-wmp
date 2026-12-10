package openid4x

import "encoding/json"

// SecretValueAuxiliaryTypes are the Credential Auxiliary Data types whose
// to_wallet entries carry a Secret Value (Auxiliary Data 7.1): an issuer
// that advertises one on a configuration delivers secret values to the
// wallet, so the credential response MUST travel encrypted. hash_commitment
// is the one type the auxiliary-data v0.1 registry defines (4.1, the
// opening the engine never handles itself); a type added to the registry
// later is added here.
var SecretValueAuxiliaryTypes = []string{"hash_commitment"}

// CredentialResponseEncryptionRequired computes the required member of the
// credential_response_encryption a generate_proof sign request carries (WMP
// OpenID4x 3.1.5.1, spec #32): true when the issuer requires encryption
// (the required flag of the issuer's own credential_response_encryption
// metadata), or when the configuration's auxiliary_data_supported.to_wallet
// lists a type whose entries carry a Secret Value (Auxiliary Data 7.1 — a
// to_wallet entry whose type is in SecretValueAuxiliaryTypes); false
// otherwise, and the client MAY decline the key.
//
// toWallet is the to_wallet array of the configuration's
// auxiliary_data_supported advertisement, verbatim; each entry is an
// auxiliary-data type object with at least a type member. An entry that is
// not an object, or carries no string type, is not evidence of a Secret
// Value: required stays as the issuer flag alone.
func CredentialResponseEncryptionRequired(issuerRequires bool, toWallet []json.RawMessage) bool {
	if issuerRequires {
		return true
	}
	for _, entry := range toWallet {
		var t struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(entry, &t) != nil {
			continue
		}
		for _, secret := range SecretValueAuxiliaryTypes {
			if t.Type == secret {
				return true
			}
		}
	}
	return false
}
