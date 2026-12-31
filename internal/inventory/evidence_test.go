package inventory

import (
	"context"

	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestImportMappedEvidence(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"root","bom-ref":"r","type":"application"}},"components":[
 {"type":"library","name":"Example_A","version":"1.0","purl":"pkg:pypi/example-a@1.0","bom-ref":"a","licenses":[{"license":{"id":"MIT"}}],"hashes":[{"alg":"SHA-256","content":"` + strings.Repeat("3", 64) + `"}],"externalReferences":[{"type":"distribution","url":"https://private.invalid"}]},
 {"type":"library","name":"b","version":"2","purl":"pkg:maven/example/b@2?type=jar","bom-ref":"b"},
 {"type":"library","name":"Example","version":"1.2","purl":"pkg:nuget/example@1.2","bom-ref":"c"}],
 "dependencies":[{"ref":"r","dependsOn":["a"]},{"ref":"a","dependsOn":["b","c"]},{"ref":"c","dependsOn":["a"]}]}`
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "example.cdx.json")
	write := func(data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	old, err := Import(ctx, path)
	if err != nil || len(old.graph) > 0 {
		t.Fatal(err)
	}
	r, err := ImportWithDetails(ctx, path, true)
	if err != nil || len(r.graph) != 3 || len(r.Components) != 3 {
		t.Fatal(r.graph, err)
	}
	data, err := Marshal(r, "demo", "test", time.Now())
	if err != nil || strings.Contains(string(data), "private.invalid") {
		t.Fatal(err)
	}
	if err = ValidateSBOM(ctx, data); err != nil {
		t.Fatal(err)
	}
	q, err := InspectWithPolicy(ctx, data, "", "version,relationship,purl", 2, time.Now())
	if err != nil || q.Policy != "pass" || q.Evidence.Direct != 1 || q.Evidence.Transitive != 2 || q.UnknownLicense != 2 || q.Evidence.Missing["hash"] != 2 {
		t.Fatal(q, err)
	}
	dup := strings.Replace(raw, `"components":[`, `"components":[{"type":"library","name":"example-a","version":"1.0","purl":"pkg:pypi/example-a@1.0","bom-ref":"copy"},`, 1)
	write(dup)
	r, err = ImportWithDetails(ctx, path, true)
	if err != nil || len(r.graph) != 0 {
		t.Fatal("merged installation was assigned a graph", err)
	}
	for _, c := range r.Components {
		if len(c.Licenses)+len(c.Hashes) != 0 {
			t.Fatal("merged evidence")
		}
	}
}
func TestQualityGate(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ date, field, want string }{
		{"", "purl", "fail"}, {"2025-12-02T00:00:00Z", "purl", "pass"}, {"2025-12-01T23:59:59Z", "version", "fail"}, {"2026-01-02T00:00:00Z", "version", "fail"}, {"2026-01-01T00:00:00Z", "supplier", "fail"},
	} {
		raw := sampleGraph
		if tc.date != "" {
			raw = strings.Replace(raw, `"metadata":{`, `"metadata":{"timestamp":"`+tc.date+`",`, 1)
		}
		q, e := InspectWithPolicy(ctx, []byte(raw), "MIT", tc.field, 30, now)
		if e != nil || q.Policy != tc.want {
			t.Fatal(tc, q, e)
		}
	}
	if _, e := InspectWithPolicy(ctx, []byte(sampleGraph), "", "licnese", 0, now); e == nil {
		t.Fatal("invalid field")
	}
}
func TestHashGraphRoundTrip(t *testing.T) {
	ctx := context.Background()
	digest := strings.Repeat("7", 64)
	raw := strings.Replace(sampleGraph, `"licenses"`, `"hashes":[{"alg":"SHA-256","content":"`+digest+`"}],"licenses"`, 1)
	spdx, err := Convert(ctx, []byte(raw), "spdx-3.0.1", "test")
	if err != nil || !strings.Contains(string(spdx), digest) {
		t.Fatal(err)
	}
	out, err := Convert(ctx, spdx, "cyclonedx-1.7", "test")
	if err != nil || !strings.Contains(string(out), digest) {
		t.Fatal(err)
	}
	if _, err = Convert(ctx, []byte(strings.Replace(string(spdx), digest, "bad", 1)), "cyclonedx-1.7", "test"); err == nil {
		t.Fatal("malformed hash")
	}
}
