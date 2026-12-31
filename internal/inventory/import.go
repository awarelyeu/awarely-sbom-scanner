package inventory

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
)

// ReadSBOMFile applies the same path and size limits to local and remote modes.
func ReadSBOMFile(ctx context.Context, path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("cannot open SBOM directory")
	}
	defer root.Close()
	data, err := safeio.ReadRegular(ctx, root, filepath.Base(path), MaxOutputBytes)
	if err != nil {
		return nil, errors.New("cannot safely read SBOM")
	}
	return data, nil
}

// Import reads a selected SBOM, not a project or archive. Only allowlisted
// package identity fields survive; URLs, file paths and arbitrary properties
// from the producer are neither followed nor forwarded to the service.
func Import(ctx context.Context, path string) (Result, error) {
	return ImportWithDetails(ctx, path, false)
}

func ImportWithDetails(ctx context.Context, path string, details bool) (Result, error) {
	r := Result{Lifecycle: Lifecycle{Name: normalization}, Scope: "imported-sbom", Inputs: []string{"CycloneDX JSON"}}
	data, err := ReadSBOMFile(ctx, path)
	if err != nil {
		return r, err
	}
	bom, err := DecodeCycloneDX(ctx, data)
	if err != nil {
		return r, err
	}
	r.importedType = bom.DeclaredType
	if bom.MissingType {
		r.Notices = append(r.Notices, "MISSING_COMPONENT_TYPE: imported legacy package identities without a declared CycloneDX type")
	}
	for _, p := range bom.Properties {
		if p.Name == "awarely:coverage" && p.Value != "complete-for-selected-inputs" {
			r.Warn("INPUT_DECLARED_PARTIAL")
		}
	}
	for _, aggregate := range bom.Aggregates {
		if aggregate != "complete" && aggregate != "not_specified" {
			r.Warn("INPUT_DECLARED_INCOMPLETE")
		}
	}
	var mapping map[string]string
	if details {
		mapping = map[string]string{}
	}
	if err := r.importMapped(ctx, bom.Components, mapping); err != nil {
		return Result{}, err
	}
	if details {
		if err := r.importEvidence(ctx, data, mapping); err != nil {
			return Result{}, err
		}
	}
	r.Notices = append(r.Notices, "IMPORTED_SBOM: coverage describes the selected file, not deployment completeness or producer authenticity")
	return r, nil
}

func (r *Result) importComponents(ctx context.Context, components []CycloneDXComponent) error {
	return r.importMapped(ctx, components, nil)
}
func (r *Result) importMapped(ctx context.Context, components []CycloneDXComponent, mapping map[string]string) error {
	ambiguous := map[string]bool{}
	for _, c := range components {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		if c.Type == "file" {
			continue
		}
		if !strings.HasPrefix(c.PURL, "pkg:") || strings.Contains(c.PURL, "#") {
			r.Warn("COMPONENT_WITHOUT_SUPPORTED_PURL")
			continue
		}
		body, query, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "?")
		eco, identity, ok := strings.Cut(body, "/")
		if !ok {
			return errors.New("invalid package URL")
		}
		if !strings.Contains("|npm|pypi|maven|nuget|golang|composer|gem|cargo|", "|"+eco+"|") {
			r.Warn("UNSUPPORTED_ECOSYSTEM")
			continue
		}
		at := strings.LastIndex(identity, "@")
		version := ""
		if at > 0 {
			version, err = url.PathUnescape(identity[at+1:])
			if err != nil {
				return rError()
			}
			identity = identity[:at]
		}
		name, err := url.PathUnescape(identity)
		if err != nil {
			return rError()
		}
		q, err := url.ParseQuery(query)
		if err != nil {
			return rError()
		}
		// Maven's default packaging is not a separate vulnerability coordinate.
		// Classifiers/custom variants need explicit support rather than being lost.
		if len(q) != 0 && !(eco == "maven" && len(q) == 1 && len(q["type"]) == 1 && (q.Get("type") == "jar" || q.Get("type") == "pom" || q.Get("type") == "war" || q.Get("type") == "ear")) {
			r.Warn("UNSUPPORTED_PACKAGE_VARIANT")
			continue
		}
		expected := c.Name
		if c.Group != "" {
			expected = c.Group + "/" + c.Name
		}
		if eco == "pypi" {
			expected = pyNormalize.ReplaceAllString(strings.ToLower(expected), "-")
			name = pyNormalize.ReplaceAllString(strings.ToLower(name), "-")
		}
		if eco == "nuget" {
			expected = strings.ToLower(expected)
			name = strings.ToLower(name)
		}
		if eco == "maven" && c.Group == "" && strings.HasSuffix(name, "/"+c.Name) {
			expected = name
		}
		componentVersion := c.Version
		// Syft represents an unversioned Go main module as UNKNOWN (or
		// (devel)) while omitting the PURL version. Preserve missing-version
		// coverage instead of inventing a version or discarding the module.
		if eco == "golang" && version == "" && (componentVersion == "UNKNOWN" || componentVersion == "(devel)") {
			componentVersion = ""
		}
		// Syft uses go1.x for stdlib's display version and 1.x in its PURL.
		// Keep it in inventory; the service explicitly leaves stdlib unevaluated.
		if eco == "golang" && name == "stdlib" && expected == "stdlib" && strings.HasPrefix(componentVersion, "go") {
			componentVersion = strings.TrimPrefix(componentVersion, "go")
		}
		if name != expected || version != componentVersion {
			return errors.New("SBOM component disagrees with its package URL")
		}
		component, err := NewComponent(eco, name, version, "imported-sbom", nil)
		if err != nil {
			return err
		}
		if version == "" {
			r.Warn("VERSION_UNKNOWN")
		}
		if mapping != nil {
			// An unreferenced duplicate is still an ambiguous installation.
			if _, duplicate := r.seen[component.Ref]; duplicate {
				ambiguous[component.Ref] = true
			}
			if c.Ref != "" {
				mapping[c.Ref] = component.Ref
			}
		}
		if err := r.Add(component); err != nil {
			return err
		}
	}
	for ref, id := range mapping {
		if ambiguous[id] {
			delete(mapping, ref)
		}
	}
	return nil
}
func rError() error { return errors.New("invalid package URL") }
