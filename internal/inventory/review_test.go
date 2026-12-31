package inventory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const sampleGraph = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"root","name":"demo"}},"components":[{"type":"library","bom-ref":"lib","purl":"pkg:npm/demo@1.2.3","name":"demo","version":"1.2.3","licenses":[{"license":{"id":"MIT"}}]}],"dependencies":[{"ref":"root","dependsOn":["lib"]}]}`

func TestGraphRoundTrip(t *testing.T) {
	ctx := context.Background()
	spdx, err := Convert(ctx, []byte(sampleGraph), "spdx-3.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spdx), "MIT") {
		t.Fatal("unexpected license inference")
	}
	for _, format := range []string{"cyclonedx-1.6", "cyclonedx-1.7"} {
		cdx, err := Convert(ctx, spdx, format, "test")
		if err != nil {
			t.Fatal(err)
		}
		p, err := project(ctx, cdx)
		if err != nil || len(p.Components) != 1 || p.Components[0].PURL != "pkg:npm/demo@1.2.3" || p.Dependencies[0].Ref != p.Metadata.Component.Ref || p.Dependencies[0].DependsOn[0] != p.Components[0].Ref {
			t.Fatal("lost subject or relationship")
		}
	}
	var doc map[string]any
	if err = json.Unmarshal(spdx, &doc); err != nil {
		t.Fatal(err)
	}
	doc["@context"] = "https://example.invalid"
	altered, _ := json.Marshal(doc)
	if _, err = Convert(ctx, altered, "cyclonedx-1.7", "test"); err == nil {
		t.Fatal("unexpected context")
	}
}
func TestLicensePolicy(t *testing.T) {
	for _, tc := range []struct{ from, to, policy, want string }{
		{"MIT", "MIT", "MIT", "pass"}, {"MIT", "MIT", "Apache-2.0", "fail"}, {"MIT", "NOASSERTION", "NOASSERTION", "fail"},
		{`"license":{"id":"MIT"}`, `"expression":"MIT OR ISC"`, "MIT", "fail"},
	} {
		q, err := Inspect(context.Background(), []byte(strings.Replace(sampleGraph, tc.from, tc.to, 1)), tc.policy)
		if err != nil || q.Policy != tc.want {
			t.Fatal(q, err)
		}
	}
}

func TestExpressionPolicy(t *testing.T) {
	for _, tc := range []struct {
		expression, want string
		unknown          int
	}{
		{"MIT OR ISC", "pass", 0}, {"MIT AND ISC", "fail", 0}, {"MIT OR ISC AND Zlib", "pass", 0},
		{"(MIT OR ISC) AND Zlib", "fail", 0}, {"(MIT AND Apache-2.0) OR ISC", "pass", 0},
		{"MIT OR NOASSERTION", "fail", 1}, {"MIT OR unknown-id", "fail", 1}, {"MIT OR", "fail", 1},
		{"MIT WITH ISC", "fail", 1}, {"MIT OR (ISC AND)", "fail", 1}, {"(MIT) ISC", "fail", 1},
		{strings.Repeat("(", 35) + "MIT" + strings.Repeat(")", 35), "fail", 1},
	} {
		raw := strings.Replace(sampleGraph, `"license":{"id":"MIT"}`, `"expression":"`+tc.expression+`"`, 1)
		q, err := InspectLicenses(context.Background(), []byte(raw), "MIT,Apache-2.0", "license", 0, time.Now(), true)
		if err != nil || q.Policy != tc.want || q.UnknownLicense != tc.unknown {
			t.Errorf("%s: %+v %v", tc.expression, q, err)
		}
	}
}
