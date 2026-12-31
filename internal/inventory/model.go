package inventory

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxComponents = 50000
const MaxManifestBytes = 5 << 20
const MaxOutputBytes = 40 << 20
const MaxCheckBytes = 32 << 20

// Legacy npm packages may contain uppercase letters; PURL identities preserve case.
var npmName = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
var pythonName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
var debName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
var versionText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.!+:~_^\-]*$`)
var npmVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$`)
var pyNormalize = regexp.MustCompile(`[-_.]+`)
var mavenName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var pathName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*(/[A-Za-z0-9][A-Za-z0-9._~-]*)*$`)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Organization struct {
	Name string `json:"name"`
}
type Component struct {
	Manufacturer       *Organization   `json:"manufacturer,omitempty"`
	Supplier           *Organization   `json:"supplier,omitempty"`
	CPE                string          `json:"cpe,omitempty"`
	Type               string          `json:"type"`
	Ref                string          `json:"bom-ref"`
	Name               string          `json:"name"`
	Version            string          `json:"version,omitempty"`
	PURL               string          `json:"purl,omitempty"`
	Properties         []Property      `json:"properties,omitempty"`
	Hashes             []Digest        `json:"hashes,omitempty"`
	Licenses           []LicenseChoice `json:"licenses,omitempty"`
	ExternalReferences []Distribution  `json:"externalReferences,omitempty"`
}
type Lifecycle struct {
	Phase string `json:"phase,omitempty"`
	Name  string `json:"name,omitempty"`
}

type Result struct {
	importedType  string
	Author        string
	Lifecycle     Lifecycle
	SyftVersion   string
	RunningKernel string
	Components    []Component
	Warnings      []string
	Notices       []string
	Inputs        []string
	Scope         string
	seen          map[string]int
	graph         []Dependency
	graphStatus   string
}

func (r *Result) Warn(code string) {
	for _, c := range r.Warnings {
		if c == code {
			return
		}
	}
	r.Warnings = append(r.Warnings, code)
}
func (r *Result) Add(c Component) error {
	if r.seen == nil {
		r.seen = map[string]int{}
	}
	if index, exists := r.seen[c.Ref]; exists {
		for _, p := range c.Properties {
			found := false
			for _, prior := range r.Components[index].Properties {
				if p == prior {
					found = true
					break
				}
			}
			if !found {
				r.Components[index].Properties = append(r.Components[index].Properties, p)
			}
		}
		return nil
	}
	if len(r.Components) >= MaxComponents {
		return errors.New("component limit exceeded; no inventory was written")
	}
	r.seen[c.Ref] = len(r.Components)
	r.Components = append(r.Components, c)
	return nil
}
func ValidText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf) {
			return false
		}
	}
	return true
}
func NewComponent(ecosystem, name, version, evidence string, qualifiers url.Values) (Component, error) {
	valid := false
	switch ecosystem {
	case "npm":
		valid = npmName.MatchString(name)
	case "pypi":
		valid = pythonName.MatchString(name)
		name = pyNormalize.ReplaceAllString(strings.ToLower(name), "-")
	case "rpm":
		valid = rpmName.MatchString(name)
	case "deb":
		valid = debName.MatchString(name)
	case "maven":
		valid = mavenName.MatchString(name)
	case "nuget", "gem", "cargo":
		valid = pythonName.MatchString(name)
	case "golang", "composer":
		valid = pathName.MatchString(name) && !strings.Contains(name, "/../")
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." {
			valid = false
		}
	}
	if !valid || !ValidText(name, 200) || (version != "" && (!ValidText(version, 100) || !versionText.MatchString(version))) {
		return Component{}, errors.New("invalid package identity")
	}
	if ecosystem == "npm" && version != "" && !npmVersion.MatchString(version) {
		return Component{}, errors.New("npm package version is not an exact release")
	}
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(p), "@", "%40")
	}
	purl := "pkg:" + ecosystem + "/" + strings.Join(parts, "/")
	if (ecosystem == "deb" || ecosystem == "rpm") && qualifiers.Get("distro") != "" {
		purl = "pkg:" + ecosystem + "/" + url.PathEscape(strings.SplitN(qualifiers.Get("distro"), "-", 2)[0]) + "/" + url.PathEscape(name)
	}
	if version != "" {
		purl += "@" + url.PathEscape(version)
	}
	if len(qualifiers) > 0 {
		purl += "?" + strings.ReplaceAll(qualifiers.Encode(), "+", "%20")
	}
	return Component{Type: "library", Ref: purl, Name: name, Version: version, PURL: purl, Properties: []Property{{"awarely:evidence", evidence}}}, nil
}

// A normalized inventory is a new document even when its input is another SBOM.
func newSerialNumber() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func Marshal(r Result, app, version string, now time.Time) ([]byte, error) {
	if !ValidText(app, 120) || !nonblank(app) {
		return nil, errors.New("application name must be 1–120 bytes without control characters")
	}
	if r.Author != "" && (!ValidText(r.Author, 120) || !nonblank(r.Author)) {
		return nil, errors.New("invalid SBOM author")
	}
	if !ValidText(version, 120) || !nonblank(version) {
		return nil, errors.New("invalid generator version")
	}
	if err := validateExport(r.Components); err != nil {
		return nil, err
	}
	r.Components = append([]Component(nil), r.Components...)
	for i := range r.Components {
		r.Components[i].Properties = append([]Property(nil), r.Components[i].Properties...)
	}
	sort.Slice(r.Components, func(i, j int) bool { return r.Components[i].Ref < r.Components[j].Ref })
	for i := range r.Components {
		sort.Slice(r.Components[i].Properties, func(a, b int) bool {
			x, y := r.Components[i].Properties[a], r.Components[i].Properties[b]
			if x.Name == y.Name {
				return x.Value < y.Value
			}
			return x.Name < y.Name
		})
	}
	r.Warnings = append([]string(nil), r.Warnings...)
	r.Inputs = append([]string(nil), r.Inputs...)
	sort.Strings(r.Warnings)
	sort.Strings(r.Inputs)
	state := "complete-for-selected-inputs"
	if len(r.Warnings) > 0 {
		state = "partial"
	}
	props := []Property{{"awarely:mode", "local"}, {"awarely:coverage", state}, {"awarely:scope", r.Scope}, {"awarely:inputs", strings.Join(r.Inputs, ",")}, {"awarely:network", "disabled"}}
	kind, origin := r.SBOMType()
	props = append(props, Property{"awarely:sbom-type", kind}, Property{"awarely:sbom-type-origin", origin})
	if r.RunningKernel != "" {
		props = append(props, Property{"awarely:running-kernel", r.RunningKernel})
	}
	for _, notice := range r.Notices {
		props = append(props, Property{"awarely:notice", notice})
	}
	for _, w := range r.Warnings {
		props = append(props, Property{"awarely:warning", w})
	}
	if r.Components == nil {
		r.Components = []Component{}
	}
	if r.Lifecycle == (Lifecycle{}) {
		r.Lifecycle = Lifecycle{Name: "Local inventory"}
	}
	tools := []map[string]string{{"type": "application", "name": "awarely-scan", "version": version}}
	if r.SyftVersion != "" {
		tools = append(tools, map[string]string{"type": "application", "name": "syft", "version": r.SyftVersion})
	}
	metadata := map[string]any{
		"timestamp":  now.UTC().Format(time.RFC3339),
		"tools":      map[string]any{"components": tools},
		"component":  map[string]string{"type": "application", "name": app},
		"lifecycles": []Lifecycle{r.Lifecycle},
	}
	if r.Author != "" {
		metadata["authors"] = []map[string]string{{"name": strings.TrimSpace(r.Author)}}
	} else {
		props = append(props, Property{"awarely:author-status", "not-declared"})
	}
	metadata["properties"] = props
	if r.graphStatus != "" {
		metadata["properties"] = append(props, Property{"awarely:dependency-coverage", r.graphStatus}, Property{"awarely:missing-evidence", "unknown, not inferred"})
		metadata["component"].(map[string]string)["bom-ref"] = appRoot
	}
	bom := struct {
		Format       string       `json:"bomFormat"`
		Spec         string       `json:"specVersion"`
		SerialNumber string       `json:"serialNumber"`
		Version      int          `json:"version"`
		Metadata     any          `json:"metadata"`
		Components   []Component  `json:"components"`
		Compositions any          `json:"compositions"`
		Dependencies []Dependency `json:"dependencies,omitempty"`
	}{"CycloneDX", "1.6", newSerialNumber(), 1, metadata, r.Components, []any{map[string]any{"aggregate": "incomplete"}}, r.graph}
	b, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b)+1 > MaxOutputBytes {
		return nil, errors.New("output exceeds the supported size limit")
	}
	return append(b, '\n'), nil
}
