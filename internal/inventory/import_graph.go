package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
)

// Keep only relationships whose endpoints survive normalization. A merged
// identity is not evidence that two installations have the same dependencies.
func (r *Result) importEvidence(ctx context.Context, data []byte, refs map[string]string) error {
	var doc struct {
		Metadata struct {
			Component struct {
				Ref string `json:"bom-ref"`
			}
		}
		Dependencies []Dependency
		Components   []struct {
			Ref                    string `json:"bom-ref"`
			Hashes                 []Digest
			Manufacturer, Supplier Organization
			CPE                    string
			ExternalReferences     []Distribution
			Licenses               []struct {
				License    struct{ ID, Name string }
				Expression string
			}
		}
	}
	if json.Unmarshal(data, &doc) != nil {
		return errors.New("invalid dependency evidence")
	}
	r.graphStatus = "partial"
	if root := doc.Metadata.Component.Ref; root != "" {
		refs[root] = appRoot
	}
	for _, item := range doc.Components {
		id := refs[item.Ref]
		i, ok := r.seen[id]
		if !ok {
			continue
		}
		c := &r.Components[i]
		c.Manufacturer = organization(item.Manufacturer.Name)
		c.Supplier = organization(item.Supplier.Name)
		c.CPE = versionedCPE(item.CPE, c.Version)
		if url := npmDistribution(c); url != "" {
			var hashes []Digest
			matched := false
			for _, ref := range item.ExternalReferences {
				if ref.Type == "distribution" && ref.URL == url {
					matched = true
					hashes = append(hashes, ref.Hashes...)
				}
			}
			if matched {
				c.ExternalReferences = []Distribution{{Type: "distribution", URL: url, Hashes: distributionHashes(hashes)}}
			}
		}
		for _, h := range item.Hashes {
			if h.Algorithm == "SHA-256" || h.Algorithm == "SHA-384" || h.Algorithm == "SHA-512" {
				if len(h.Content) != hashLengths[h.Algorithm] || !hexDigest.MatchString(h.Content) {
					return errors.New("invalid package digest")
				}
				c.Hashes = append(c.Hashes, h)
			}
		}
		if len(item.Licenses) == 1 {
			l := item.Licenses[0]
			if l.Expression == "" && (l.License.ID == "") != (l.License.Name == "") {
				addLicense(c, l.License.ID+l.License.Name, false)
			} else if l.License.ID == "" && l.License.Name == "" {
				addLicense(c, l.Expression, true)
			}
		}
	}
	for _, e := range doc.Dependencies {
		if err := ctx.Err(); err != nil {
			return err
		}
		from := refs[e.Ref]
		if from == "" || e.DependsOn == nil {
			continue
		}
		targets := []string{}
		for _, ref := range e.DependsOn {
			if to := refs[ref]; to != "" {
				targets = append(targets, to)
			}
		}
		if len(targets) == 0 && len(e.DependsOn) > 0 {
			continue
		}
		sort.Strings(targets)
		r.graph = append(r.graph, Dependency{from, targets})
	}
	sort.Slice(r.graph, func(i, j int) bool { return r.graph[i].Ref < r.graph[j].Ref })
	return nil
}
