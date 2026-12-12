package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLargeSelectedCycloneDXImport(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
	for i := 0; i < MaxComponents; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"qa-component-%[1]d","version":"1.0.0","type":"library","purl":"pkg:npm/qa-component-%[1]d@1.0.0","properties":[]}`, i)
	}
	if b.Len() <= MaxManifestBytes {
		t.Fatal("fixture too small")
	}
	path := filepath.Join(t.TempDir(), "inventory.cdx.json")
	write := func(suffix string) {
		if err := os.WriteFile(path, []byte(b.String()+suffix), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("]}")
	result, err := Import(context.Background(), path)
	if err != nil || len(result.Components) != MaxComponents {
		t.Fatal("lost components", len(result.Components), err)
	}
	write(`,{"type":"library","name":"extra","version":"1.0.0","purl":"pkg:npm/extra@1.0.0"}]}`)
	if _, err = Import(context.Background(), path); err == nil {
		t.Fatal("oversized SBOM succeeded")
	}
	write("")
	if _, err = Import(context.Background(), path); err == nil {
		t.Fatal("truncated SBOM succeeded")
	}
}
