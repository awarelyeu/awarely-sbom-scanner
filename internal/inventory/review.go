package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
)

type Quality struct {
	Components     int             `json:"components"`
	MissingVersion int             `json:"missingVersion"`
	MissingPURL    int             `json:"missingPurl"`
	UnknownLicense int             `json:"unknownLicense"`
	Disallowed     int             `json:"disallowedLicense"`
	Evidence       *EvidenceReport `json:"evidence,omitempty"`
	Policy         string          `json:"policy"`
}
type projection struct {
	Metadata struct {
		Component Component
		Timestamp string
	}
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
	return InspectWithPolicy(ctx, data, policy, "", 0, time.Now())
}

type EvidenceReport struct {
	Missing    map[string]int `json:"missing"`
	Direct     int            `json:"direct"`
	Transitive int            `json:"transitive"`
	Unlinked   int            `json:"unlinked"`
	Freshness  string         `json:"freshness"`
}

func known(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "none", "noassertion", "unknown", "n/a", "?":
		return false
	}
	return true
}
func reach(p projection) map[string]int {
	root := p.Metadata.Component.Ref
	depths := map[string]int{}
	if root == "" {
		return depths
	}
	nodes := map[string]bool{root: true}
	for _, c := range p.Components {
		if c.Ref != "" {
			nodes[c.Ref] = true
		}
	}
	graph := map[string][]string{}
	for _, d := range p.Dependencies {
		graph[d.Ref] = d.DependsOn
	}
	queue := []string{root}
	depths[root] = 0
	for i := 0; i < len(queue); i++ {
		from := queue[i]
		for _, to := range graph[from] {
			if _, ok := depths[to]; !ok && nodes[to] {
				depths[to] = depths[from] + 1
				queue = append(queue, to)
			}
		}
	}
	return depths
}
func InspectWithPolicy(ctx context.Context, data []byte, policy, require string, maxDays int, now time.Time) (Quality, error) {
	return InspectLicenses(ctx, data, policy, require, maxDays, now, false)
}
func InspectLicenses(ctx context.Context, data []byte, policy, require string, maxDays int, now time.Time, expressions bool) (Quality, error) {
	q := Quality{Policy: "not_requested"}
	if expressions && policy == "" {
		return q, errors.New("license expressions require an explicit allowlist")
	}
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
	required := map[string]bool{}
	evidence := EvidenceReport{Missing: map[string]int{"version": 0, "purl": 0, "manufacturer": 0, "supplier": 0, "cpe": 0, "hash": 0, "distributionHash": 0, "uri": 0, "license": 0, "relationship": 0}, Freshness: "unknown"}
	if maxDays < 0 || maxDays > 3650 {
		return q, errors.New("invalid age limit")
	}
	if require != "" || maxDays > 0 {
		q.Evidence = &evidence
		q.Policy = "pass"
		if q.Components == 0 {
			q.Policy = "fail"
		}
		if require != "" {
			for _, k := range strings.Split(require, ",") {
				if _, ok := evidence.Missing[k]; !ok || required[k] {
					return q, errors.New("invalid or duplicate required evidence field")
				}
				required[k] = true
			}
		}
		if maxDays > 0 {
			if t, e := time.Parse(time.RFC3339Nano, p.Metadata.Timestamp); e == nil && !t.After(now.Add(5*time.Minute)) {
				evidence.Freshness = "fresh"
				if now.Sub(t) > time.Duration(maxDays)*24*time.Hour {
					evidence.Freshness = "stale"
				}
			}
			if evidence.Freshness != "fresh" {
				q.Policy = "fail"
			}
		} else {
			evidence.Freshness = "not_requested"
		}
	}
	depths := reach(p)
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
		hasLicense := licenseLabel.MatchString(label) && known(label)
		permitted := allowed[label]
		if expressions && len(c.Choices) == 1 {
			l := c.Choices[0]
			if l.Expression != "" && l.License.ID == "" && l.License.Name == "" {
				hasLicense, permitted = licenseDecision(l.Expression, allowed)
			}
		}
		if q.Evidence != nil {
			if err := ctx.Err(); err != nil {
				return Quality{}, err
			}
			hasURI, archive := false, false
			for _, ref := range c.ExternalReferences {
				if u, e := url.Parse(ref.URL); e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
					hasURI = true
					if ref.Type == "distribution" && len(distributionHashes(ref.Hashes)) > 0 {
						archive = true
					}
				}
			}
			strong := false
			for _, h := range c.Hashes {
				if h.Algorithm == "SHA-256" || h.Algorithm == "SHA-384" || h.Algorithm == "SHA-512" {
					strong = true
				}
			}
			depth := depths[c.Ref]
			switch depth {
			case 0:
				evidence.Unlinked++
			case 1:
				evidence.Direct++
			default:
				evidence.Transitive++
			}
			for k, v := range map[string]bool{"version": known(c.Version), "purl": known(c.PURL), "manufacturer": c.Manufacturer != nil && known(c.Manufacturer.Name), "supplier": c.Supplier != nil && known(c.Supplier.Name), "license": hasLicense, "cpe": strings.HasPrefix(c.CPE, "cpe:2.3:") || strings.HasPrefix(c.CPE, "cpe:/"), "uri": hasURI, "hash": strong, "distributionHash": archive, "relationship": depth > 0} {
				if !v {
					evidence.Missing[k]++
					if required[k] {
						q.Policy = "fail"
					}
				}
			}
		}
		if !hasLicense {
			q.UnknownLicense++
		} else if policy != "" && !permitted {
			q.Disallowed++
		}
	}
	if policy != "" && (q.Components == 0 || q.Disallowed+q.UnknownLicense > 0) {
		q.Policy = "fail"
	}
	return q, nil
}

// HasVersionedURL checks the version on the package itself, before qualifiers.
func HasVersionedURL(c Component) bool {
	body := strings.SplitN(c.PURL, "?", 2)[0]
	i := strings.LastIndex(body, "@")
	if i <= strings.LastIndex(body, "/") || i < 0 || strings.Contains(c.PURL, "#") || !known(c.Version) || !versionText.MatchString(c.Version) {
		return false
	}
	version, err := url.PathUnescape(body[i+1:])
	return err == nil && version == c.Version
}
