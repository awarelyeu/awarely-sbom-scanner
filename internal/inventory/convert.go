package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

const spdxContext = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

var unsupportedGraph = errors.New("expected one flat package graph with a named root and local dependencies")

type identity struct {
	Ref     string   `json:"bom-ref"`
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"`
	URL     string   `json:"purl,omitempty"`
	Type    string   `json:"type"`
	Hashes  []Digest `json:"hashes,omitempty"`
}
type flatGraph struct {
	Root     identity
	Packages []identity
	Edges    []Dependency
}

func fromSPDX(raw []byte) (flatGraph, error) {
	var g flatGraph
	var doc struct {
		Context string `json:"@context"`
		Graph   []struct {
			Type, SpdxID, Name, RelationshipType, From, SpecVersion string
			ID                                                      string `json:"@id"`
			CreationInfo, Created                                   string
			CreatedBy, CreatedUsing                                 []string
			To, RootElement, Element                                []string
			Version                                                 string            `json:"software_packageVersion"`
			URL                                                     string            `json:"software_packageUrl"`
			Verified                                                []json.RawMessage `json:"verifiedUsing"`
		} `json:"@graph"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Context != spdxContext {
		return g, unsupportedGraph
	}
	ids := map[string]bool{}
	nodes := map[string]identity{}
	var creation, document, bom, subject string
	var members, creators []string
	relationships := map[string]bool{}
	for _, n := range doc.Graph {
		if n.Type != "CreationInfo" {
			continue
		}
		if _, err := time.Parse(time.RFC3339Nano, n.Created); err != nil || creation != "" || n.ID == "" || n.SpecVersion != "3.0.1" || len(n.CreatedBy) == 0 {
			return g, unsupportedGraph
		}
		creation = n.ID
		creators = append(n.CreatedBy, n.CreatedUsing...)
	}
	for _, n := range doc.Graph {
		if n.Type == "CreationInfo" {
			continue
		}
		if n.SpdxID == "" || ids[n.SpdxID] || n.CreationInfo != creation {
			return g, unsupportedGraph
		}
		ids[n.SpdxID] = true
		switch n.Type {
		case "SpdxDocument":
			if document != "" || len(n.RootElement) != 1 {
				return g, unsupportedGraph
			}
			document = n.RootElement[0]
		case "software_Sbom":
			if bom != "" || len(n.RootElement) != 1 {
				return g, unsupportedGraph
			}
			subject = n.RootElement[0]
			bom = n.SpdxID
			members = n.Element
		case "software_Package":
			component := identity{n.SpdxID, n.Name, n.Version, n.URL, "library", nil}
			for _, method := range n.Verified {
				var h struct{ Type, Algorithm, HashValue string }
				if json.Unmarshal(method, &h) != nil || h.Type != "Hash" {
					continue
				}
				alg := map[string]string{"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}[h.Algorithm]
				if alg == "" {
					continue
				}
				if len(h.HashValue) != hashLengths[alg] || !hexDigest.MatchString(h.HashValue) {
					return g, unsupportedGraph
				}
				component.Hashes = append(component.Hashes, Digest{alg, h.HashValue})
			}
			nodes[n.SpdxID] = component
		case "Relationship":
			relationships[n.SpdxID] = true
			if n.RelationshipType != "dependsOn" || len(n.To) == 0 {
				return g, unsupportedGraph
			}
			g.Edges = append(g.Edges, Dependency{n.From, n.To})
		case "Tool", "SoftwareAgent", "Organization", "Person":
		default:
			return g, unsupportedGraph
		}
	}
	if creation == "" || bom == "" || bom != document || nodes[subject].Name == "" {
		return g, unsupportedGraph
	}
	for _, id := range creators {
		if !ids[id] {
			return g, unsupportedGraph
		}
	}
	g.Root = nodes[subject]
	g.Root.Type = "application"
	seen := map[string]bool{}
	for _, id := range members {
		if seen[id] {
			return g, unsupportedGraph
		}
		seen[id] = true
		delete(relationships, id)
		if !ids[id] {
			return g, unsupportedGraph
		}
		if n, ok := nodes[id]; ok {
			if id != subject {
				g.Packages = append(g.Packages, n)
			}
			delete(nodes, id)
		}
	}
	if len(nodes) != 0 || len(relationships) != 0 {
		return g, unsupportedGraph
	}
	return g, nil
}

func (g flatGraph) spdx(id, version, now string) object {
	create := "_:creation"
	elem := func(kind, key string) object { return object{"type": kind, "spdxId": key, "creationInfo": create} }
	agent := elem("SoftwareAgent", id+"#agent")
	agent["name"] = "awarely-scan"
	tool := elem("Tool", id+"#tool")
	tool["name"] = "awarely-scan " + version
	doc := elem("SpdxDocument", id)
	bom := elem("software_Sbom", id+"#sbom")
	header := object{"type": "CreationInfo", "@id": create, "specVersion": "3.0.1", "created": now, "createdBy": []any{agent["spdxId"]}, "createdUsing": []any{tool["spdxId"]}}
	doc["profileConformance"] = []string{"core", "software"}
	doc["rootElement"] = []any{bom["spdxId"]}
	graph := []object{header, agent, tool, doc, bom}
	members := []string{}
	for _, p := range append([]identity{g.Root}, g.Packages...) {
		n := elem("software_Package", p.Ref)
		n["name"] = p.Name
		var verified []object
		for _, h := range p.Hashes {
			alg := map[string]string{"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}[h.Algorithm]
			if alg != "" {
				verified = append(verified, object{"type": "Hash", "algorithm": alg, "hashValue": h.Content})
			}
		}
		if len(verified) > 0 {
			n["verifiedUsing"] = verified
		}
		if p.Version != "" {
			n["software_packageVersion"] = p.Version
		}
		if p.URL != "" {
			n["software_packageUrl"] = p.URL
		}
		graph = append(graph, n)
		members = append(members, p.Ref)
	}
	for i, e := range g.Edges {
		if len(e.DependsOn) == 0 {
			continue
		}
		key := fmt.Sprintf("%s#dep-%d", id, i)
		n := elem("Relationship", key)
		n["relationshipType"] = "dependsOn"
		n["from"] = e.Ref
		n["to"] = e.DependsOn
		n["completeness"] = "incomplete"
		graph = append(graph, n)
		members = append(members, key)
	}
	bom["rootElement"] = []string{g.Root.Ref}
	bom["element"] = members
	doc["element"] = append([]string{id + "#agent", id + "#tool", id + "#sbom"}, members...)
	return object{"@context": spdxContext, "@graph": graph}
}

// Do not promote a distribution digest or package-verification code into a component hash.
func portableHashes(hashes []Digest) []Digest {
	var out []Digest
	for _, h := range hashes {
		switch h.Algorithm {
		case "SHA-256", "SHA-384", "SHA-512":
			out = append(out, h)
		}
	}
	return out
}

func Convert(ctx context.Context, data []byte, to, version string) ([]byte, error) {
	if to != "spdx-3.0.1" && to != "cyclonedx-1.6" && to != "cyclonedx-1.7" {
		return nil, unsupportedGraph
	}
	if err := ValidateCheck(ctx, data); err != nil {
		return nil, err
	}
	var kind struct {
		Context   json.RawMessage `json:"@context"`
		BomFormat string
	}
	if json.Unmarshal(data, &kind) != nil {
		return nil, unsupportedGraph
	}
	var g flatGraph
	if kind.Context != nil {
		if kind.BomFormat != "" || to == "spdx-3.0.1" {
			return nil, unsupportedGraph
		}
		var err error
		if g, err = fromSPDX(data); err != nil {
			return nil, err
		}
	} else {
		var err error
		if g, err = cycloneGraph(ctx, data); err != nil {
			return nil, err
		}
	}
	if g.Root.Name == "" || len(g.Packages) == 0 {
		return nil, unsupportedGraph
	}
	serial := newSerialNumber()
	refs := map[string]string{}
	for i := -1; i < len(g.Packages); i++ {
		n := &g.Root
		if i >= 0 {
			n = &g.Packages[i]
		}
		ref := fmt.Sprintf("%s#package-%d", serial, i+1)
		if n.Ref != "" {
			if _, dup := refs[n.Ref]; dup {
				return nil, unsupportedGraph
			}
			refs[n.Ref] = ref
		}
		n.Ref = ref
	}
	for i, e := range g.Edges {
		if refs[e.Ref] == "" {
			return nil, unsupportedGraph
		}
		g.Edges[i].Ref = refs[e.Ref]
		for j, t := range e.DependsOn {
			if refs[t] == "" {
				return nil, unsupportedGraph
			}
			e.DependsOn[j] = refs[t]
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var doc object
	if to == "spdx-3.0.1" {
		doc = g.spdx(serial, version, now)
	} else {
		meta := object{"timestamp": now, "component": g.Root, "tools": object{"components": []object{{"type": "application", "name": "awarely-scan", "version": version}}}, "properties": []Property{{"awarely:coverage", "partial"}, {"awarely:scope", "converted package graph"}}}
		doc = object{"bomFormat": "CycloneDX", "specVersion": to[len("cyclonedx-"):], "serialNumber": serial, "version": 1, "metadata": meta, "components": g.Packages, "compositions": []object{{"aggregate": "incomplete"}}}
		if len(g.Edges) > 0 {
			doc["dependencies"] = g.Edges
		}
	}
	b, err := json.Marshal(doc)
	if err != nil || len(b)+1 > MaxOutputBytes {
		return nil, unsupportedGraph
	}
	var checked flatGraph
	if to == "spdx-3.0.1" {
		checked, err = fromSPDX(b)
	} else {
		checked, err = cycloneGraph(ctx, b)
	}
	if err != nil {
		return nil, err
	}
	if !preserved(g, checked) {
		return nil, errors.New("converted package identities, SHA-2 values or local edges changed")
	}
	return append(b, '\n'), nil
}

func cycloneGraph(ctx context.Context, data []byte) (flatGraph, error) {
	p, err := project(ctx, data)
	if err != nil {
		return flatGraph{}, err
	}
	root := p.Metadata.Component
	var g flatGraph
	g.Root = identity{root.Ref, root.Name, root.Version, root.PURL, "application", portableHashes(root.Hashes)}
	for _, c := range p.Components {
		g.Packages = append(g.Packages, identity{c.Ref, c.Name, c.Version, c.PURL, "library", portableHashes(c.Hashes)})
	}
	g.Edges = p.Dependencies
	return g, nil
}

// Re-read the emitted bytes. Compare only the portable graph, excluding
// empty edge declarations that have no equivalent SPDX relationship.
func preserved(want, got flatGraph) bool {
	same := func(a, b identity) bool {
		return a.Ref == b.Ref && a.Name == b.Name && a.Version == b.Version && a.URL == b.URL && slices.Equal(a.Hashes, b.Hashes)
	}
	edges := func(es []Dependency) [][2]string {
		var out [][2]string
		for _, e := range es {
			for _, to := range e.DependsOn {
				out = append(out, [2]string{e.Ref, to})
			}
		}
		return out
	}
	return same(want.Root, got.Root) && slices.EqualFunc(want.Packages, got.Packages, same) && slices.Equal(edges(want.Edges), edges(got.Edges))
}
