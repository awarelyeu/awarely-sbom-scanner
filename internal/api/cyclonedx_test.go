package api

import (
	"context"
	"strings"
	"testing"
)

func TestCheckAndSyncRejectInvalidCycloneDXBeforeProjection(t *testing.T) {
	const base = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3","bom-ref":"c","properties":[{"name":"awarely:evidence","value":"resolved-lockfile"}]}]}`
	if _, err := DecodeSnapshot(context.Background(), []byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{
		strings.Replace(base, `"type":`, `"components":[{"name":"hidden"}],"type":`, 1),
		strings.Replace(base, `"components":`, `"dependencies":[{"ref":"c","dependsOn":["absent"]}],"components":`, 1),
		strings.Replace(base, `"components":`, `"version":false,"components":`, 1),
	} {
		if s, err := DecodeSnapshot(context.Background(), []byte(doc)); err == nil || len(s.Components) != 0 {
			t.Fatalf("invalid projection: %v", err)
		}
	}
}
