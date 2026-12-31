package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflineReviewContract(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "project.cdx.json")
	output := filepath.Join(dir, "graph.spdx.json")
	reverse := filepath.Join(dir, "converted.cdx.json")
	const sample = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"name":"root","type":"application","bom-ref":"app"}},"components":[{"name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3","type":"library","bom-ref":"a","licenses":[{"license":{"id":"MIT"}}]}],"dependencies":[{"ref":"app","dependsOn":["a"]}]}`
	if err := os.WriteFile(input, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(want int, args ...string) []byte {
		t.Helper()
		var out, diagnostic bytes.Buffer
		if code := run(context.Background(), args, &out, &diagnostic); code != want {
			t.Fatalf("%v returned %d instead of %d: %s", args, code, want, diagnostic.String())
		}
		return out.Bytes()
	}
	for _, tc := range []struct {
		list, policy string
		code         int
	}{{"MIT,ISC", "pass", 0}, {"Apache-2.0", "fail", 1}} {
		raw := invoke(tc.code, "inspect", "--input", input, "--allow-licenses", tc.list)
		var summary struct {
			Policy     string
			Components int
		}
		if json.Unmarshal(raw, &summary) != nil || summary.Policy != tc.policy || summary.Components != 1 {
			t.Fatal(string(raw))
		}
	}
	invoke(2, "inspect", "--input", input, "--allow-licenses", "")
	invoke(2, "assess", "--input", input)
	invoke(0, "inspect", "--input", input, "--require", "relationship,version,purl,license")
	invoke(1, "inspect", "--input", input, "--require", "manufacturer")
	invoke(1, "inspect", "--input", input, "--max-age-days", "90")
	invoke(2, "inspect", "--input", input, "--max-age-days", "0")
	invoke(2, "vex", "--input", input)
	invoke(0, "import", "--input", input, "--output", filepath.Join(dir, "details.cdx.json"), "--details")
	args := []string{"convert", "--input", input, "--output", output, "--to", "spdx-3.0.1"}
	invoke(2, args...)
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("no output expected before consent")
	}
	args = append(args, "--allow-loss")
	invoke(0, args...)
	before, err := os.ReadFile(output)
	if err != nil || !json.Valid(before) {
		t.Fatal("expected JSON output", err)
	}
	invoke(2, args...)
	if after, err := os.ReadFile(output); err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing file changed")
	}
	invoke(0, "convert", "--input", output, "--to", "cyclonedx-1.7", "--output", reverse, "--allow-loss")
	invoke(0, "validate", "--input", reverse)
	invoke(1, "inspect", "--input", reverse, "--allow-licenses", "MIT")
}
