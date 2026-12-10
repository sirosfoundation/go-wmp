package proof

import (
	"crypto/x509"
	"strings"
)

// The DNS-based identifier scheme whose entries match on a label boundary
// (WMP Core 8.2.2): x509:san:dns:.
const dnsIdentifierPrefix = "x509:san:dns:"

// Anchor is one trust anchor (WMP Core 8.2.2): the certificates it roots,
// and the identifiers it may vouch for. An anchor whose Identifiers list
// is empty vouches for nothing — fail closed.
type Anchor struct {
	// Roots are the certificates this anchor roots: a chain verifies
	// against them (leaf first, the intermediates of the proof's x5c).
	Roots *x509.CertPool
	// Identifiers are the entries this anchor may vouch for, each a
	// literal prefix or, for the DNS-based scheme, a domain entry
	// (8.2.2's two forms; see IdentifierEntries.VouchesFor). An empty list
	// vouches for nothing.
	Identifiers IdentifierEntries
}

// IdentifierEntries lists the identifiers one anchor may vouch for
// (WMP Core 8.2.2). An entry has one of two forms:
//
//   - a literal prefix, which matches every identifier that begins with it,
//     character for character (did:web:example.eu: matches
//     did:web:example.eu:alice); or
//   - for the DNS-based scheme, a domain entry x509:san:dns:example.eu,
//     which matches the name example.eu and every name below it, on a label
//     boundary (alice.example.eu matches; notexample.eu does not). A
//     wildcard character in an entry has no meaning and is not interpreted.
//
// An identifier outside every entry is refused as in 8.2.1, whatever its
// credential verified against.
type IdentifierEntries []string

// VouchesFor reports whether identifier is inside the entries (WMP Core
// 8.2.2). An empty list vouches for nothing.
func (e IdentifierEntries) VouchesFor(identifier string) bool {
	for _, entry := range e {
		if strings.HasPrefix(entry, dnsIdentifierPrefix) && strings.HasPrefix(identifier, dnsIdentifierPrefix) {
			// The DNS form: a name and every name below it, on a label
			// boundary. The wildcard has no meaning; it is a character
			// that a DNS label never carries, so a wildcarded entry
			// matches only the literal name that spells it.
			name := strings.TrimPrefix(identifier, dnsIdentifierPrefix)
			domain := strings.TrimPrefix(entry, dnsIdentifierPrefix)
			if name == domain || strings.HasSuffix(name, "."+domain) {
				return true
			}
			continue
		}
		if strings.HasPrefix(identifier, entry) {
			return true
		}
	}
	return false
}
