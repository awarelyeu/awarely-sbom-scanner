package api

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAssessmentCoverageAndIdentity(t *testing.T) {
	s := Snapshot{Coverage: "partial"}
	for _, name := range []string{"a", "b", "c", "d"} {
		s.Components = append(s.Components, Component{Ecosystem: "npm", Name: name, Version: "1.0.0", Evidence: "resolved-lockfile"})
	}
	raw, _ := json.Marshal(map[string]any{
		"schemaVersion": 1, "status": "complete", "components": s.Components,
		"coverage": map[string]any{"componentsSubmitted": 4, "from": "2026-01-01T00:00:00Z", "to": "2026-12-01T00:00:00Z", "catalogGeneratedAt": "2026-12-01T00:00:00Z", "inventoryCoverage": "partial", "unevaluated": []any{map[string]any{"componentIndex": 2, "reason": "no data"}}},
		"matches":  []any{map[string]any{"cveId": "EUVD-2026-7", "components": []any{map[string]any{"componentIndex": 0, "precision": "version"}, map[string]any{"componentIndex": 1, "precision": "product"}}}},
		"summary":  map[string]int{"matchedCves": 1, "componentMatches": 2}})
	rows, err := Assess(context.Background(), s, raw)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"affected", "unknown", "unevaluated", "unknown"} {
		if rows[i].Status != want {
			t.Fatal(rows)
		}
	}
	s.Components[0].Version = "2.0.0"
	if _, err = Assess(context.Background(), s, raw); err == nil {
		t.Fatal("accepted mismatched version")
	}
}
