package inventory

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

const appRoot = "awarely-application"

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type License struct {
	Name string `json:"name"`
}
type LicenseChoice struct {
	License    *License `json:"license,omitempty"`
	Expression string   `json:"expression,omitempty"`
}
type Distribution struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Hashes []Digest `json:"hashes,omitempty"`
}
type Digest struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}
type lockEntry struct {
	Link                                                                  bool
	Name, Version, Resolved, Integrity                                    string
	License                                                               any
	Dependencies, OptionalDependencies, DevDependencies, PeerDependencies map[string]string
}

var licenseLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]{0,89}$`)

// Conservative profile for common two-license SPDX expressions. Keep
// expression syntax separate from the single-label allowlist.
var licensePair = regexp.MustCompile(`^(?:MIT|ISC|BSD-2-Clause|BSD-3-Clause|Apache-2\.0|Zlib) (?:AND|OR) (?:MIT|ISC|BSD-2-Clause|BSD-3-Clause|Apache-2\.0|Zlib)$`)

func addLicense(c *Component, label string, expression bool) {
	if !expression && licenseLabel.MatchString(label) && known(label) {
		c.Licenses = []LicenseChoice{{License: &License{Name: label}}}
		return
	}
	if strings.HasPrefix(label, "(") && strings.HasSuffix(label, ")") {
		label = label[1 : len(label)-1]
	}
	if licensePair.MatchString(label) {
		c.Licenses = []LicenseChoice{{Expression: label}}
	}
}

func npmDistribution(c *Component) string {
	if !strings.HasPrefix(c.PURL, "pkg:npm/") || !npmName.MatchString(c.Name) || !npmVersion.MatchString(c.Version) {
		return ""
	}
	basename := c.Name[strings.LastIndex(c.Name, "/")+1:]
	return "https://registry.npmjs.org/" + c.Name + "/-/" + basename + "-" + c.Version + ".tgz"
}

func addEvidence(c *Component, p lockEntry) {
	if l, ok := p.License.(string); ok {
		addLicense(c, l, false)
	}
	// Registry integrity describes the archive. Never copy a private registry
	// or an arbitrary path from a lockfile.
	standard := npmDistribution(c)
	if standard == "" || p.Resolved != standard {
		return
	}
	var hashes []Digest
	for _, token := range strings.Fields(p.Integrity) {
		alg, b64, ok := strings.Cut(token, "-")
		if !ok || len(b64) > 90 {
			continue
		}
		name := map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}[alg]
		decoded, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err == nil && name != "" && len(decoded)*2 == hashLengths[name] {
			hashes = append(hashes, Digest{name, hex.EncodeToString(decoded)})
		}
	}
	c.ExternalReferences = []Distribution{{Type: "distribution", URL: standard, Hashes: distributionHashes(hashes)}}
}

func (r *Result) lockEvidence(ctx context.Context, data []byte) error {
	var lock struct{ Packages map[string]lockEntry }
	if json.Unmarshal(data, &lock) != nil {
		return errors.New("invalid npm dependency metadata")
	}
	ids := map[string]string{"": appRoot}
	r.graphStatus = "selected-lock"
	if _, ok := lock.Packages[""]; !ok {
		r.graphStatus = "partial"
	}
	copies := map[string]int{}
	for path, p := range lock.Packages {
		if path == "" {
			continue
		}
		if p.Link || !strings.HasPrefix(path, "node_modules/") || p.Version == "" || strings.Contains(path, "..") {
			r.graphStatus = "partial"
			continue
		}
		name := p.Name
		if name == "" {
			name = path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		}
		c, err := NewComponent("npm", name, p.Version, "resolved-lockfile", nil)
		index, ok := r.seen[c.Ref]
		if err != nil || !ok {
			r.graphStatus = "partial"
			continue
		}
		ids[path] = c.Ref
		copies[c.Ref]++
		if copies[c.Ref] == 1 {
			addEvidence(&r.Components[index], p)
		} else {
			// Merged copies may have different installation or license evidence.
			r.Components[index].Licenses = nil
			r.Components[index].ExternalReferences = nil
			r.graphStatus = "partial"
		}
	}
	edges := map[string]map[string]bool{}
	unresolved := map[string]bool{}
	for path, p := range lock.Packages {
		if err := ctx.Err(); err != nil {
			return err
		}
		from, ok := ids[path]
		if !ok {
			continue
		}
		if edges[from] == nil {
			edges[from] = map[string]bool{}
		}
		groups := []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies}
		if path == "" {
			groups = append(groups, p.DevDependencies)
		}
		for _, group := range groups {
			for name := range group {
				if !npmName.MatchString(name) {
					unresolved[from] = true
					r.graphStatus = "partial"
					continue
				}
				parent := path
				for {
					candidate := "node_modules/" + name
					if parent != "" {
						candidate = parent + "/" + candidate
					}
					if to, ok := ids[candidate]; ok {
						edges[from][to] = true
						break
					}
					if _, exists := lock.Packages[candidate]; exists || parent == "" {
						unresolved[from] = true
						r.graphStatus = "partial"
						break
					}
					i := strings.LastIndex(parent, "/node_modules/")
					if i < 0 {
						parent = ""
					} else {
						parent = parent[:i]
					}
				}
			}
		}
	}
	for ref, targets := range edges {
		if (unresolved[ref] || copies[ref] > 1) && len(targets) == 0 {
			continue
		}
		d := Dependency{ref, []string{}}
		for to := range targets {
			d.DependsOn = append(d.DependsOn, to)
		}
		sort.Strings(d.DependsOn)
		r.graph = append(r.graph, d)
	}
	sort.Slice(r.graph, func(i, j int) bool { return r.graph[i].Ref < r.graph[j].Ref })
	return nil
}
