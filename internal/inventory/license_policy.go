package inventory

import "strings"

// Only known identifiers in the supported expression profile. Other
// identifiers, LicenseRef and WITH require a manual review even inside OR.
const expressionIDs = " MIT ISC Zlib Apache-2.0 BSD-2-Clause BSD-3-Clause 0BSD MPL-2.0 Unlicense CC0-1.0 BSL-1.0 EPL-2.0 GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later AGPL-3.0-only AGPL-3.0-or-later "

// AND binds more tightly than OR. Always consume both operands, including
// the unused alternative: a malformed expression must never pass a policy.
func licenseDecision(s string, allow map[string]bool) (valid, accepted bool) {
	if len(s) > 1024 {
		return false, false
	}
	tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))
	if len(tokens) == 0 || len(tokens) > 64 {
		return false, false
	}
	i := 0
	take := func(w string) bool {
		if i < len(tokens) && tokens[i] == w {
			i++
			return true
		}
		return false
	}
	var or func() bool
	valid = true
	atom := func() bool {
		if take("(") {
			v := or()
			if !take(")") {
				valid = false
			}
			return v
		}
		if i == len(tokens) {
			valid = false
			return false
		}
		id := tokens[i]
		i++
		if !strings.Contains(expressionIDs, " "+id+" ") {
			valid = false
		}
		return allow[id]
	}
	and := func() bool {
		v := atom()
		for take("AND") {
			v = atom() && v
		}
		return v
	}
	or = func() bool {
		v := and()
		for take("OR") {
			v = and() || v
		}
		return v
	}
	accepted = or()
	valid = valid && i == len(tokens)
	return valid, valid && accepted
}
