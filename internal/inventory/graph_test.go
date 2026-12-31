package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLockGraphOptIn(t *testing.T) {
	dir := t.TempDir()
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1.0.0","license":"MIT","dependencies":{"b":"^2"},"resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"node_modules/b":{"version":"1.0.0","resolved":"https://private.invalid/secret"},"node_modules/a/node_modules/b":{"version":"2.0.0","dependencies":{"missing":"1"}}}}`
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0600); err != nil {
		t.Fatal(err)
	}
	for _, details := range []bool{false, true} {
		ctx := context.Background()
		r, err := AppWithDetails(ctx, dir, "npm", details)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Marshal(r, "demo", "test", time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		if err = ValidateSBOM(ctx, raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "private.invalid") || strings.Contains(string(raw), "node_modules/") {
			t.Fatal("unexpected registry or path")
		}
		var doc struct {
			Dependencies []Dependency
			Components   []Component
		}
		if json.Unmarshal(raw, &doc) != nil || len(doc.Components) != 3 {
			t.Fatal("identity changed")
		}
		if !details {
			if len(doc.Dependencies) > 0 || len(doc.Components[0].Licenses) > 0 {
				t.Fatal("legacy changed")
			}
			continue
		}
		if r.graphStatus != "partial" || len(doc.Dependencies) != 3 || len(doc.Components[0].ExternalReferences[0].Hashes) != 1 || doc.Components[0].Licenses[0].License.Name != "MIT" {
			t.Fatal("evidence")
		}
		edges := map[string]string{}
		for _, d := range doc.Dependencies {
			edges[d.Ref] = strings.Join(d.DependsOn, ",")
		}
		if edges[appRoot] != "pkg:npm/a@1.0.0" || edges["pkg:npm/a@1.0.0"] != "pkg:npm/b@2.0.0" {
			t.Fatal(edges)
		}
	}
}

func TestDetailedManifestDeclaredEdges(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"demo":"1.0.0","other":"^2"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("demo==2.0.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := AppWithDetails(context.Background(), dir, "", true)
	if err != nil || len(r.graph) != 1 || r.graph[0].Ref != appRoot || len(r.graph[0].DependsOn) != 2 || len(r.Components) != 3 || r.graphStatus != "partial" {
		t.Fatal(r.graph, err)
	}
	for _, ref := range r.graph[0].DependsOn {
		if !strings.HasPrefix(r.Components[r.seen[ref]].PURL, "pkg:npm/") {
			t.Fatal("unproven direct edge")
		}
	}
}
