// Package api implements explicit, authenticated remote operations. The local
// collector remains independent of this package and never discovers credentials.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Component struct {
	Ecosystem           string `json:"ecosystem"`
	Name                string `json:"name"`
	Version             string `json:"version"`
	Evidence            string `json:"evidence"`
	Distribution        string `json:"distribution,omitempty"`
	DistributionVersion string `json:"distributionVersion,omitempty"`
	Architecture        string `json:"architecture,omitempty"`
	SourcePackage       string `json:"sourcePackage,omitempty"`
	SourceVersion       string `json:"sourceVersion,omitempty"`
	RPMVendor           string `json:"rpmVendor,omitempty"`
	RPMModule           string `json:"rpmModule,omitempty"`
}
type Snapshot struct {
	RunningKernel    string      `json:"runningKernel,omitempty"`
	SchemaVersion    int         `json:"schemaVersion"`
	CollectorVersion string      `json:"collectorVersion"`
	Coverage         string      `json:"coverage"`
	Components       []Component `json:"components"`
}

func ReadSnapshot(ctx context.Context, path string) (Snapshot, error) {
	var snapshot Snapshot
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return snapshot, errors.New("cannot open SBOM directory")
	}
	defer root.Close()
	b, err := safeio.ReadRegular(ctx, root, filepath.Base(path), inventory.MaxOutputBytes)
	if err != nil {
		return snapshot, errors.New("cannot safely read SBOM")
	}
	return DecodeSnapshot(ctx, b)
}

func DecodeSnapshot(ctx context.Context, b []byte) (Snapshot, error) {
	var snapshot Snapshot
	if err := inventory.ValidateSBOM(ctx, b); err != nil {
		return snapshot, err
	}
	var bom struct {
		Format   string `json:"bomFormat"`
		Spec     string `json:"specVersion"`
		Metadata struct {
			Properties []inventory.Property `json:"properties"`
		} `json:"metadata"`
		Components json.RawMessage `json:"components"`
	}
	if json.Unmarshal(b, &bom) != nil || bom.Format != "CycloneDX" || bom.Spec != "1.6" || bom.Components == nil || bytes.Equal(bytes.TrimSpace(bom.Components), []byte("null")) {
		return snapshot, errors.New("expected bounded CycloneDX 1.6 inventory with a components array")
	}
	var components []inventory.Component
	if json.Unmarshal(bom.Components, &components) != nil {
		return snapshot, errors.New("expected bounded CycloneDX 1.6 inventory with a components array")
	}
	if len(components) > inventory.MaxComponents {
		return snapshot, errors.New("inventory exceeds 50,000 components; no data was sent")
	}
	coverage := "partial"
	coverageFound := false
	kernel := ""
	for _, p := range bom.Metadata.Properties {
		if p.Name == "awarely:running-kernel" {
			if kernel != "" || !inventory.ValidKernel(p.Value) {
				return snapshot, errors.New("invalid or duplicate running kernel")
			}
			kernel = p.Value
		}
		if p.Name == "awarely:coverage" {
			if coverageFound {
				return snapshot, errors.New("ambiguous coverage metadata")
			}
			coverageFound = true
			if p.Value == "complete-for-selected-inputs" {
				coverage = "complete"
			}
		}
	}
	snapshot = Snapshot{SchemaVersion: 1, RunningKernel: kernel, Coverage: coverage, Components: []Component{}}
	seen := map[string]bool{}
	for _, c := range components {
		if err := ctx.Err(); err != nil {
			return Snapshot{}, err
		}
		if !strings.HasPrefix(c.PURL, "pkg:") || strings.Contains(c.PURL, "#") {
			return Snapshot{}, errors.New("component needs a supported package URL")
		}
		body, rawQuery, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "?")
		ecosystem, identity, ok := strings.Cut(body, "/")
		if !ok {
			return Snapshot{}, errors.New("invalid package URL")
		}
		at := strings.LastIndex(identity, "@")
		version := ""
		if at > 0 {
			var err error
			version, err = url.PathUnescape(identity[at+1:])
			if err != nil {
				return Snapshot{}, errors.New("invalid package version")
			}
			identity = identity[:at]
		}
		name, err := url.PathUnescape(identity)
		if err != nil {
			return Snapshot{}, errors.New("invalid package identity")
		}
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return Snapshot{}, errors.New("invalid package qualifiers")
		}
		out := Component{Ecosystem: ecosystem, Name: name, Version: version}
		if ecosystem == "deb" || ecosystem == "rpm" {
			distro, packageName, valid := strings.Cut(name, "/")
			if !valid || ((ecosystem == "deb" && distro != "debian" && distro != "ubuntu") || (ecosystem == "rpm" && distro != "rocky" && distro != "almalinux" && distro != "amzn")) {
				return Snapshot{}, errors.New("unsupported distribution")
			}
			out.Name, out.Distribution, out.Architecture = packageName, distro, q.Get("arch")
			if !strings.HasPrefix(q.Get("distro"), distro+"-") {
				return Snapshot{}, errors.New("distribution qualifier required")
			}
			out.DistributionVersion = strings.TrimPrefix(q.Get("distro"), distro+"-")
			if len(q) != 2 || len(q["arch"]) != 1 || len(q["distro"]) != 1 || out.DistributionVersion == "" || out.Architecture == "" {
				return Snapshot{}, errors.New("invalid distribution qualifiers")
			}
		} else if !strings.Contains("|npm|pypi|maven|nuget|golang|composer|gem|cargo|", "|"+ecosystem+"|") || len(q) != 0 {
			return Snapshot{}, errors.New("unsupported package identity")
		}
		if c.Name != out.Name || c.Version != version {
			return Snapshot{}, errors.New("SBOM name/version disagrees with package URL")
		}
		sourceSeen := map[string]bool{}
		for _, p := range c.Properties {
			if p.Name == "awarely:source-package" || p.Name == "awarely:source-version" {
				if (ecosystem != "deb" && ecosystem != "rpm") || sourceSeen[p.Name] || p.Value == "" {
					return Snapshot{}, errors.New("invalid source package metadata")
				}
				sourceSeen[p.Name] = true
				if p.Name == "awarely:source-package" {
					out.SourcePackage = p.Value
				} else {
					out.SourceVersion = p.Value
				}
			}
			if p.Name == "awarely:rpm-vendor" || p.Name == "awarely:rpm-module" {
				if ecosystem != "rpm" || sourceSeen[p.Name] || !inventory.ValidText(p.Value, 200) {
					return Snapshot{}, errors.New("invalid RPM metadata")
				}
				sourceSeen[p.Name] = true
				if p.Name == "awarely:rpm-vendor" {
					out.RPMVendor = p.Value
				} else {
					out.RPMModule = p.Value
				}
			}
			if p.Name == "awarely:evidence" {
				if out.Evidence != "" {
					return Snapshot{}, errors.New("ambiguous component evidence")
				}
				out.Evidence = p.Value
			}
		}
		if out.SourcePackage != "" || out.SourceVersion != "" {
			if out.SourcePackage == "" || out.SourceVersion == "" {
				return Snapshot{}, errors.New("incomplete source package metadata")
			}
			if _, err := inventory.NewComponent(ecosystem, out.SourcePackage, out.SourceVersion, "installed-dpkg", nil); err != nil {
				return Snapshot{}, err
			}
		}
		if out.Evidence != "resolved-lockfile" && out.Evidence != "declared-manifest" && out.Evidence != "declared-requirements" && out.Evidence != "installed-dpkg" && out.Evidence != "installed-rpm" && out.Evidence != "imported-sbom" {
			return Snapshot{}, errors.New("component evidence is missing or unsupported")
		}
		if _, err := inventory.NewComponent(ecosystem, out.Name, out.Version, out.Evidence, nil); err != nil {
			return Snapshot{}, err
		}
		if out.Version == "" || strings.HasPrefix(out.Evidence, "declared-") {
			snapshot.Coverage = "partial"
		}
		if seen[c.PURL] {
			return Snapshot{}, errors.New("duplicate package identity")
		}
		seen[c.PURL] = true
		if ecosystem == "golang" {
			out.Ecosystem = "go"
		}
		if ecosystem == "gem" {
			out.Ecosystem = "rubygems"
		}
		snapshot.Components = append(snapshot.Components, out)
	}
	return snapshot, nil
}
