package inventory

import (
	"context"
	"strings"
	"testing"
	"time"
)

const sampleBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"metadata":{"component":{"type":"application","name":"app","bom-ref":"root"}},
"components":[{"type":"library","name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3","bom-ref":"child"}],
"services":[{"name":"backend","bom-ref":"api"}],
"dependencies":[{"ref":"root","dependsOn":["child","api"]},{"ref":"child","dependsOn":[]}],
"compositions":[{"aggregate":"complete","assemblies":["root"]}]}`

func TestCycloneDXProfile(t *testing.T) {
	for _, spec := range []string{"1.4", "1.5", "1.6", "1.7"} {
		doc := strings.Replace(sampleBOM, "1.6", spec, 1)
		if spec == "1.4" {
			doc = strings.Replace(doc, `"child","api"`, `"child"`, 1)
		}
		result, err := importFixture(t, doc)
		if err != nil || len(result.Components) != 1 || len(result.Warnings) != 0 {
			t.Fatal(spec, err, result)
		}
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"version", "1.6", "1.8"},
		{"schema mismatch", `"version":1`, `"$schema":"http://cyclonedx.org/schema/bom-1.5.schema.json"`},
		{"revision", `"version":1`, `"version":0`},
		{"serial", `"version":1`, `"serialNumber":"invalid"`},
		{"timestamp", `"metadata":{`, `"metadata":{"timestamp":"2026-02-31T12:00:00Z",`},
		{"type", `"library"`, `"not-a-type"`},
		{"null version", `"version":"1.2.3"`, `"version":null`},
		{"hash", `"type":"library"`, `"type":"library","hashes":[{"alg":"SHA-256","content":"1234"}]`},
		{"properties", `"type":"library"`, `"type":"library","properties":[{"name":"x","value":false}]`},
		{"duplicate reference", `"bom-ref":"api"`, `"bom-ref":"child"`},
		{"nested reference", `"type":"library"`, `"type":"library","components":[{"type":"file","name":"duplicate","bom-ref":"root"}]`},
		{"bad dependencies", `"dependsOn":[]`, `"dependsOn":null`},
		{"misspelled dependency field", `"dependsOn":[]`, `"dependsON":[]`},
		{"missing source", `"ref":"root"`, `"ref":"missing"`},
		{"missing target", `"dependsOn":[]`, `"dependsOn":["missing"]`},
		{"duplicate target", `"dependsOn":[]`, `"dependsOn":["api","api"]`},
		{"duplicate node", `"ref":"child"`, `"ref":"root"`},
		{"bad provides", `"dependsOn":[]`, `"provides":["missing"]`},
		{"bad composition", `"assemblies":["root"]`, `"assemblies":["missing"]`},
		{"malformed external link", `"assemblies":["root"]`, `"assemblies":["urn:cdx:bad#link"]`},
		{"partial purl", `"pkg:npm/demo@1.2.3"`, `"broken"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(sampleBOM, tc.old, tc.replacement, 1)
			if doc == sampleBOM {
				t.Fatal("unchanged fixture")
			}
			if r, err := importFixture(t, doc); err == nil || len(r.Components) > 0 {
				t.Fatal("expected atomic rejection", err)
			}
		})
	}
}

func TestCycloneDXVersionSpecificReferences(t *testing.T) {
	doc := strings.Replace(sampleBOM, `"dependsOn":[]`, `"provides":["api"]`, 1)
	doc = strings.Replace(doc, `"assemblies":["root"]`, `"assemblies":["urn:cdx:3e671687-395b-41f5-a3a6-68111fefed91/2#library"]`, 1)
	if err := ValidateSBOM(context.Background(), []byte(doc)); err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(doc, "1.6", "1.5", 1)
	if err := ValidateSBOM(context.Background(), []byte(old)); err == nil || !strings.Contains(err.Error(), "provides") {
		t.Fatal("expected provides to require 1.6", err)
	}
}

func TestCycloneDXOutputValidation(t *testing.T) {
	c, err := NewComponent("npm", "demo", "1.2.3", "resolved-lockfile", nil)
	if err != nil {
		t.Fatal(err)
	}
	render := func(rows ...Component) ([]byte, error) {
		return Marshal(Result{Components: rows}, "demo", "test", time.Unix(0, 0))
	}
	b, err := render(c)
	if err != nil || ValidateSBOM(context.Background(), b) != nil {
		t.Fatal("valid output rejected", err)
	}
	bad := c
	bad.Version = "1.2.4"
	for _, rows := range [][]Component{{c, c}, {bad}, {{}}} {
		if b, err := render(rows...); err == nil || len(b) != 0 {
			t.Fatal("published inconsistent output")
		}
	}
}
