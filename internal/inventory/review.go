package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type Quality struct {
	Components     int    `json:"components"`
	MissingVersion int    `json:"missingVersion"`
	MissingPURL    int    `json:"missingPurl"`
	UnknownLicense int    `json:"unknownLicense"`
	Disallowed     int    `json:"disallowedLicense"`
	Policy         string `json:"policy"`
}
type projection struct {
	Metadata   struct{ Component Component }
	Components []struct {
		Component
		Choices []struct {
			License    struct{ ID, Name string }
			Expression string
		} `json:"licenses"`
	}
	Dependencies []Dependency
}

func project(ctx context.Context, data []byte) (projection, error) {
	var p projection
	bom, err := DecodeCycloneDX(ctx, data)
	if err != nil {
		return p, err
	}
	if bom.Nested || json.Unmarshal(data, &p) != nil || len(bom.Components) != len(p.Components) {
		return p, errors.New("review requires a flat CycloneDX component list")
	}
	return p, nil
}

// Match single, explicitly listed license labels. No SPDX expression is
// evaluated as a substring, and a missing license cannot pass an allowlist.
func Inspect(ctx context.Context, data []byte, policy string) (Quality, error) {
	q := Quality{Policy: "not_requested"}
	allowed := map[string]bool{}
	if policy != "" {
		for _, l := range strings.Split(policy, ",") {
			if !licenseLabel.MatchString(l) {
				return q, errors.New("expected comma-separated license labels")
			}
			allowed[l] = true
		}
		q.Policy = "pass"
	}
	p, err := project(ctx, data)
	if err != nil {
		return q, err
	}
	q.Components = len(p.Components)
	for _, c := range p.Components {
		if c.Version == "" {
			q.MissingVersion++
		}
		if c.PURL == "" {
			q.MissingPURL++
		}
		label := ""
		if len(c.Choices) == 1 {
			l := c.Choices[0]
			if l.Expression == "" && (l.License.ID == "") != (l.License.Name == "") {
				label = l.License.ID + l.License.Name
			}
		}
		if !licenseLabel.MatchString(label) || strings.EqualFold(label, "NOASSERTION") || strings.EqualFold(label, "NONE") || strings.EqualFold(label, "unknown") {
			q.UnknownLicense++
		} else if policy != "" && !allowed[label] {
			q.Disallowed++
		}
	}
	if policy != "" && (q.Components == 0 || q.Disallowed+q.UnknownLicense > 0) {
		q.Policy = "fail"
	}
	return q, nil
}
