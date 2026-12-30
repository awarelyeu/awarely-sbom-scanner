package inventory

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestCollectionTypeDoesNotInheritAnImportedClaim(t *testing.T) {
	r := Result{Lifecycle: Lifecycle{Phase: "pre-build"}}
	if kind, origin := r.SBOMType(); kind != "source" || origin != "collection" {
		t.Fatal(kind, origin)
	}
	r = Result{Lifecycle: Lifecycle{Name: "Syft directory scan"}, importedType: "runtime", SyftVersion: "1.2.3"}
	if kind, origin := r.SBOMType(); kind != "unknown" || origin != "collection" {
		t.Fatal(kind, origin)
	}
}

func TestSBOMTypeRoundTrip(t *testing.T) {
	for _, tc := range []struct{ lifecycle, declared, want string }{
		{`[{"phase":"pre-build"}]`, "", "source"},
		{`[{"phase":"build"}]`, "", "build"},
		{`[{"phase":"post-build"}]`, "", "unknown"},
		{`[{"phase":"post-build"}]`, "analysed", "analysed"},
		{`[{"name":"Installed package inventory"}]`, "", "deployed"},
		{`[{"phase":"operations"}]`, "", "unknown"},
		{`[{"phase":"operations"}]`, "runtime", "runtime"},
		{`[{"name":"Runtime"}]`, "", "runtime"},
		{`[{"name":"Syft directory scan"}]`, "", "unknown"},
		{`[{"name":"Installed package inventory"}]`, "runtime", "unknown"},
		{`[{"phase":"pre-build"}]`, "build", "unknown"},
		{`[{"phase":"build"},{"phase":"operations"}]`, "", "unknown"},
		{`[{"phase":"build","name":"Runtime"}]`, "", "unknown"},
		{`null`, "runtime", "unknown"},
		{`[null]`, "", "unknown"},
		{`[]`, "unexpected", "unknown"},
		{`[]`, "", "unknown"},
		{`[]`, "duplicate", "unknown"},
	} {
		props := []Property{{"awarely:inventory:mode", "runtime"}}
		if tc.declared == "duplicate" {
			props = append(props, Property{"awarely:sbom-type", "build"}, Property{"awarely:sbom-type", "build"})
		} else if tc.declared != "" {
			props = append(props, Property{"awarely:sbom-type", tc.declared})
		}
		values, _ := json.Marshal(props)
		input := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"lifecycles":` + tc.lifecycle + `,"properties":` + string(values) + `},"components":[{"type":"library","name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3"}]}`
		for range 2 {
			r, err := importFixture(t, input)
			if err != nil {
				t.Fatal(tc, err)
			}
			out, err := Marshal(r, "demo", "test", time.Unix(0, 0))
			if err != nil {
				t.Fatal(tc, err)
			}
			doc, err := DecodeCycloneDX(context.Background(), out)
			if err != nil {
				t.Fatal(tc, err)
			}
			got := map[string]string{}
			for _, p := range doc.Properties {
				got[p.Name] = p.Value
			}
			if got["awarely:sbom-type"] != tc.want || got["awarely:sbom-type-origin"] != "import" {
				t.Fatalf("%+v: %v", tc, got)
			}
			input = string(out)
		}
	}
}
