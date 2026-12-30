package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// CycloneDXDocument is the inventory projection. Only fields consumed by the
// scanner survive validation. No external schema, link or package is fetched.
type CycloneDXDocument struct {
	Spec         string
	DeclaredType string
	Properties   []Property
	Components   []CycloneDXComponent
	Aggregates   []string
	MissingType  bool
	Nested       bool
	subject      releaseSubject
}
type CycloneDXComponent struct {
	Component
	Group string
}

type object = map[string]any

var cdxSerial = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var cdxLink = regexp.MustCompile(`^urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[1-9][0-9]*#.+$`)
var cdxPURL = regexp.MustCompile(`^pkg:[a-zA-Z][a-zA-Z0-9.+-]*/[^/?#[:space:]][^[:space:]]*$`)
var hashLengths = map[string]int{
	"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128,
	"SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128, "BLAKE2b-256": 64,
	"BLAKE2b-384": 96, "BLAKE2b-512": 128, "BLAKE3": 64, "Streebog-256": 64, "Streebog-512": 128,
}
var hexDigest = regexp.MustCompile(`^[a-fA-F0-9]+$`)

func stringField(row object, field string) string { s, _ := row[field].(string); return s }
func nonblank(s string) bool                      { return strings.TrimSpace(s) != "" }
func arrayField(row object, field string) ([]any, bool) {
	v, exists := row[field]
	if !exists {
		return nil, true
	}
	a, ok := v.([]any)
	return a, ok
}
func stringFields(row object, fields ...string) bool {
	for _, field := range fields {
		if v, exists := row[field]; exists {
			if _, ok := v.(string); !ok {
				return false
			}
		}
	}
	return true
}

func componentType(spec, typ string) bool {
	switch typ {
	case "application", "framework", "library", "container", "operating-system", "device", "firmware", "file":
		return true
	case "platform", "device-driver", "machine-learning-model", "data":
		return spec >= "1.5"
	case "cryptographic-asset":
		return spec >= "1.6"
	}
	return false
}

func validAggregate(spec, agg string) bool {
	switch agg {
	case "complete", "incomplete", "incomplete_first_party_only", "incomplete_third_party_only", "unknown", "not_specified":
		return true
	case "incomplete_first_party_proprietary_only", "incomplete_first_party_opensource_only", "incomplete_third_party_proprietary_only", "incomplete_third_party_opensource_only":
		return spec >= "1.5"
	}
	return false
}

func readProperties(row object) ([]Property, error) {
	list, ok := arrayField(row, "properties")
	if !ok {
		return nil, errors.New("CycloneDX properties must be an array")
	}
	var props []Property
	for _, item := range list {
		p, ok := item.(object)
		if !ok || !nonblank(stringField(p, "name")) || !stringFields(p, "value") {
			return nil, errors.New("invalid CycloneDX property")
		}
		props = append(props, Property{stringField(p, "name"), stringField(p, "value")})
	}
	return props, nil
}

func validHashes(row object, spec string) bool {
	hashes, ok := arrayField(row, "hashes")
	if !ok {
		return false
	}
	for _, raw := range hashes {
		h, _ := raw.(object)
		alg, content := stringField(h, "alg"), stringField(h, "content")
		if (spec < "1.7" && strings.HasPrefix(alg, "Streebog-")) || len(content) != hashLengths[alg] || !hexDigest.MatchString(content) {
			return false
		}
	}
	return true
}

type bomGraph struct {
	spec        string
	refs        map[string]bool
	count       int
	missingType bool
}

func (g *bomGraph) register(row object) error {
	if _, ok := row["bom-ref"]; !ok {
		return nil
	}
	ref := stringField(row, "bom-ref")
	if !nonblank(ref) || g.refs[ref] {
		return errors.New("empty or duplicate CycloneDX bom-ref")
	}
	g.refs[ref] = true
	return nil
}

// References may point ahead in the document. Resolve them after collecting
// all component and service identities, including the metadata root.
func (g *bomGraph) links(row object, key string, external bool) error {
	list, ok := arrayField(row, key)
	if !ok {
		return errors.New("invalid CycloneDX reference list")
	}
	seen := map[string]bool{}
	for _, v := range list {
		ref, _ := v.(string)
		if seen[ref] || (!g.refs[ref] && !(external && g.spec >= "1.5" && cdxLink.MatchString(ref))) {
			return errors.New("duplicate or unresolved CycloneDX " + key + " reference")
		}
		seen[ref] = true
	}
	return nil
}

func (g *bomGraph) relationships(bom object, doc *CycloneDXDocument) error {
	deps, ok := arrayField(bom, "dependencies")
	if !ok {
		return errors.New("invalid CycloneDX dependencies")
	}
	seen := map[string]bool{}
	for _, raw := range deps {
		row, _ := raw.(object)
		for key := range row {
			if key != "ref" && key != "dependsOn" && key != "provides" {
				return errors.New("unknown CycloneDX dependency field")
			}
		}
		ref := stringField(row, "ref")
		if !g.refs[ref] || seen[ref] {
			return errors.New("duplicate or unresolved CycloneDX dependency ref")
		}
		seen[ref] = true
		if _, ok := row["provides"]; ok && g.spec < "1.6" {
			return errors.New("CycloneDX provides requires 1.6 or later")
		}
		for _, key := range []string{"dependsOn", "provides"} {
			if err := g.links(row, key, false); err != nil {
				return err
			}
		}
	}
	compositions, ok := arrayField(bom, "compositions")
	if !ok {
		return errors.New("invalid CycloneDX compositions")
	}
	for _, raw := range compositions {
		row, _ := raw.(object)
		agg := stringField(row, "aggregate")
		if !validAggregate(g.spec, agg) {
			return errors.New("invalid CycloneDX composition aggregate")
		}
		for _, key := range []string{"assemblies", "dependencies"} {
			if err := g.links(row, key, true); err != nil {
				return err
			}
		}
		doc.Aggregates = append(doc.Aggregates, agg)
	}
	return nil
}

func validPackageURL(s string) bool {
	if !cdxPURL.MatchString(s) {
		return false
	}
	path, _, _ := strings.Cut(s, "#")
	path, _, _ = strings.Cut(path, "?")
	if strings.HasSuffix(path, "@") || strings.HasSuffix(path, "/") {
		return false
	}
	_, err := url.PathUnescape(s)
	return err == nil
}

func (g *bomGraph) visit(ctx context.Context, rows []any, service bool, doc *CycloneDXDocument) error {
	for _, raw := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, ok := raw.(object)
		name := stringField(row, "name")
		if !ok || !nonblank(name) || !stringFields(row, "group", "version") {
			return errors.New("invalid CycloneDX component or service identity")
		}
		if err := g.register(row); err != nil {
			return err
		}
		props, err := readProperties(row)
		if err != nil {
			return err
		}
		if service {
			children, ok := arrayField(row, "services")
			if !ok {
				return errors.New("invalid nested CycloneDX services")
			}
			if err := g.visit(ctx, children, true, nil); err != nil {
				return err
			}
			continue
		}
		typ, purl := stringField(row, "type"), stringField(row, "purl")
		if _, exists := row["type"]; exists {
			if !componentType(g.spec, typ) {
				return errors.New("invalid CycloneDX component type for specVersion")
			}
		} else {
			g.missingType = true
		}
		if _, exists := row["purl"]; exists && !validPackageURL(purl) {
			return errors.New("invalid CycloneDX package URL")
		}
		if !validHashes(row, g.spec) {
			return errors.New("invalid CycloneDX component hash algorithm or digest")
		}
		children, ok := arrayField(row, "components")
		if !ok {
			return errors.New("invalid nested CycloneDX components")
		}
		if doc != nil {
			g.count++
			if g.count > MaxComponents {
				return errors.New("SBOM component limit exceeded")
			}
			if len(children) > 0 {
				doc.Nested = true
			}
		}
		if err := g.visit(ctx, children, false, doc); err != nil {
			return err
		}
		if doc != nil {
			c := Component{Type: typ, Ref: stringField(row, "bom-ref"), Name: name, Version: stringField(row, "version"), PURL: purl, Properties: props}
			doc.Components = append(doc.Components, CycloneDXComponent{Component: c, Group: stringField(row, "group")})
		}
	}
	return nil
}

// DecodeCycloneDX validates the supported inventory profile before projecting
// any rows. Maps preserve exact JSON key names (unlike case-folded struct tags).
func DecodeCycloneDX(ctx context.Context, b []byte) (CycloneDXDocument, error) {
	var empty CycloneDXDocument
	if err := validateJSON(ctx, b, MaxOutputBytes, 2500000, 16384); err != nil {
		return empty, err
	}
	var bom object
	if json.Unmarshal(b, &bom) != nil || bom["bomFormat"] != "CycloneDX" {
		return empty, errors.New("expected a CycloneDX JSON document")
	}
	spec := stringField(bom, "specVersion")
	if spec != "1.4" && spec != "1.5" && spec != "1.6" && spec != "1.7" {
		return empty, errors.New("expected CycloneDX specVersion 1.4–1.7")
	}
	if _, ok := bom["$schema"]; ok {
		schema := stringField(bom, "$schema")
		path := "://cyclonedx.org/schema/bom-" + spec + ".schema.json"
		if schema != "http"+path && schema != "https"+path {
			return empty, errors.New("CycloneDX $schema disagrees with specVersion")
		}
	}
	if v, ok := bom["version"]; ok || spec == "1.4" {
		n, valid := v.(float64)
		if !valid || n < 1 || math.Trunc(n) != n || n > 9007199254740991 {
			return empty, errors.New("expected a positive integer CycloneDX document version")
		}
	}
	if _, ok := bom["serialNumber"]; ok && !cdxSerial.MatchString(stringField(bom, "serialNumber")) {
		return empty, errors.New("invalid CycloneDX serialNumber")
	}
	rows, ok := bom["components"].([]any)
	if !ok || len(rows) > MaxComponents {
		return empty, errors.New("expected a bounded CycloneDX components array")
	}
	doc := CycloneDXDocument{Spec: spec}
	graph := bomGraph{spec: spec, refs: make(map[string]bool)}
	if raw, exists := bom["metadata"]; exists {
		metadata, ok := raw.(object)
		if !ok {
			return empty, errors.New("invalid CycloneDX metadata")
		}
		if _, exists := metadata["timestamp"]; exists {
			if _, err := time.Parse(time.RFC3339, stringField(metadata, "timestamp")); err != nil {
				return empty, errors.New("invalid CycloneDX metadata timestamp")
			}
		}
		props, err := readProperties(metadata)
		if err != nil {
			return empty, err
		}
		doc.Properties = props
		doc.DeclaredType = declaredType(metadata, props)
		if root, ok := metadata["component"]; ok {
			if err := graph.visit(ctx, []any{root}, false, nil); err != nil {
				return empty, err
			}
			doc.subject = releaseRoot(metadata)
		}
	}
	if err := graph.visit(ctx, rows, false, &doc); err != nil {
		return empty, err
	}
	services, ok := arrayField(bom, "services")
	if !ok {
		return empty, errors.New("invalid CycloneDX services")
	}
	if err := graph.visit(ctx, services, true, nil); err != nil {
		return empty, err
	}
	if err := graph.relationships(bom, &doc); err != nil {
		return empty, err
	}
	doc.MissingType = graph.missingType
	return doc, nil
}

// ValidateSBOM checks the inventory profile, including package identities.
// Legacy type omissions are accepted by import with a notice, not here.
func ValidateSBOM(ctx context.Context, b []byte) error {
	doc, err := DecodeCycloneDX(ctx, b)
	if err != nil {
		return err
	}
	return doc.validateInventory(ctx)
}

func (doc CycloneDXDocument) validateInventory(ctx context.Context) error {
	if doc.MissingType {
		return errors.New("missing CycloneDX component type")
	}
	var result Result
	return result.importComponents(ctx, doc.Components)
}

// Validate the fixed 1.6 writer's typed input before emitting bytes. Rebuild
// each local identity using the same rules as collection, including distro
// qualifiers. Avoid parsing another 40 MiB document at the fleet limit.
func validateExport(components []Component) error {
	if len(components) > MaxComponents {
		return errors.New("SBOM component limit exceeded")
	}
	seen := make(map[string]bool, len(components))
	for _, c := range components {
		if c.Type != "library" || c.Ref == "" || seen[c.Ref] || c.Ref != c.PURL || !validPackageURL(c.PURL) {
			return errors.New("invalid or duplicate generated CycloneDX component reference")
		}
		seen[c.Ref] = true
		body, query, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "?")
		eco, _, _ := strings.Cut(body, "/")
		qualifiers, err := url.ParseQuery(query)
		if err != nil {
			return errors.New("invalid generated package qualifiers")
		}
		expected, err := NewComponent(eco, c.Name, c.Version, "", qualifiers)
		if err != nil || c.PURL != expected.PURL || c.Name != expected.Name {
			return errors.New("generated CycloneDX component disagrees with its package URL")
		}
		for _, p := range c.Properties {
			if !nonblank(p.Name) {
				return errors.New("invalid generated CycloneDX property")
			}
		}
	}
	return nil
}
