package inventory

import (
	"regexp"
	"strings"
)

// Only retain the declared organization name. Contacts, addresses and URLs
// may contain personal data. Never promote an author or publisher to a role.
var orgLabel = regexp.MustCompile(`^[\pL\pN][\pL\pM\pN .,&'()+_-]*$`)

func organization(s string) *Organization {
	s = strings.TrimSpace(s)
	if !known(s) || len(s) > 160 || !orgLabel.MatchString(s) {
		return nil
	}
	return &Organization{Name: s}
}

// A conservative subset of the formatted CPE 2.3 binding. No wildcard
// versions, URI binding, inferred vendor or translation from a package name.
var cpeToken = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func versionedCPE(s, version string) string {
	if len(s) > 512 || !known(version) {
		return ""
	}
	parts := strings.Split(s, ":")
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" || parts[2] != "a" || parts[5] != version {
		return ""
	}
	for i, token := range parts[3:] {
		if i >= 3 && (token == "*" || token == "-") {
			continue
		}
		if !cpeToken.MatchString(token) {
			return ""
		}
	}
	return s
}

// Discard an ambiguous archive digest set. Keep a deterministic order
// independent of the order of the lockfile or imported references.
func distributionHashes(input []Digest) []Digest {
	byAlgorithm := map[string]string{}
	for _, h := range input {
		switch h.Algorithm {
		case "SHA-256", "SHA-384", "SHA-512":
		default:
			continue
		}
		if len(h.Content) != hashLengths[h.Algorithm] || !hexDigest.MatchString(h.Content) {
			return nil
		}
		value := strings.ToLower(h.Content)
		if prior := byAlgorithm[h.Algorithm]; prior != "" && prior != value {
			return nil
		}
		byAlgorithm[h.Algorithm] = value
	}
	var hashes []Digest
	for _, alg := range []string{"SHA-512", "SHA-384", "SHA-256"} {
		if value := byAlgorithm[alg]; value != "" {
			hashes = append(hashes, Digest{alg, value})
		}
	}
	return hashes
}
