package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineCycloneDXValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.cdx.json")
	const valid = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3"}]}`
	for _, tc := range []struct {
		input string
		want  int
	}{
		{valid, 0},
		{strings.Replace(valid, `"type":"library",`, "", 1), 2},
		{strings.Replace(valid, "demo@", "different@", 1), 2},
		{strings.Replace(valid, `"components"`, `"dependencies":[{"ref":"absent"}],"components"`, 1), 2},
	} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"validate", "--input", path}, &stdout, &stderr); code != tc.want {
			t.Fatal(code, stdout.String(), stderr.String())
		}
		after, err := os.ReadFile(path)
		if err != nil || string(after) != tc.input {
			t.Fatal("input modified")
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("validation created output")
	}
}

func TestNativeEcosystemSelectionInMixedProject(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}`,
		"requirements.txt":  "requests==2.31.0\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		ecosystem   string
		count, code int
	}{{"npm", 1, 0}, {"python", 1, 3}, {"", 2, 3}, {"java", 0, 2}} {
		t.Run(tc.ecosystem, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "inventory.json")
			args := []string{"app", "--path", dir, "--output", output}
			if tc.ecosystem != "" {
				args = append(args, "--ecosystem", tc.ecosystem)
			}
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), args, &stdout, &stderr); code != tc.code {
				t.Fatalf("code=%d: %s", code, stderr.String())
			}
			if tc.code == 2 {
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("invalid ecosystem published output")
				}
				return
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var sbom struct {
				Components []struct {
					Name string `json:"name"`
				} `json:"components"`
			}
			if err := json.Unmarshal(data, &sbom); err != nil {
				t.Fatal(err)
			}
			if len(sbom.Components) != tc.count {
				t.Fatalf("components=%v", sbom.Components)
			}
			if tc.ecosystem == "npm" && sbom.Components[0].Name != "demo" {
				t.Fatal("npm included Python dependency")
			}
			if tc.ecosystem == "python" && sbom.Components[0].Name != "requests" {
				t.Fatal("Python included npm dependency")
			}
		})
	}
}

func TestCLIContracts(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}`), 0600)
	dest := filepath.Join(t.TempDir(), "report.json")
	cases := []struct {
		args []string
		code int
	}{
		{nil, 0}, {[]string{"version"}, 0}, {[]string{"check"}, 2}, {[]string{"sync"}, 2},
		{[]string{"app"}, 2}, {[]string{"app", "--timeout", "0", "--output", dest}, 2},
		{[]string{"host", "--all-packages", "--select", "nginx", "--output", dest}, 2},
		{[]string{"app", "--path", dir, "--output", dest, "--name", "sample"}, 0},
		{[]string{"app", "--path", dir, "--output", dest}, 4},
	}
	for _, c := range cases {
		var out, stderr bytes.Buffer
		if code := run(context.Background(), c.args, &out, &stderr); code != c.code {
			t.Fatalf("%v: got %d expected %d: %s", c.args, code, c.code, stderr.String())
		}
	}
}
func TestPartialAndErrorsAreNotSuccess(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("requests>=2\n"), 0600)
	var out, stderr bytes.Buffer
	code := run(context.Background(), []string{"app", "--path", dir, "--output", filepath.Join(t.TempDir(), "report.json")}, &out, &stderr)
	if code != 3 || !strings.Contains(stderr.String(), "Partial inventory") {
		t.Fatal(code, stderr.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code = run(ctx, []string{"app", "--path", dir, "--output", filepath.Join(t.TempDir(), "report.json")}, &out, &stderr); code != 5 {
		t.Fatal(code)
	}
}

func TestDetailedLoggingKeepsStdoutAndInventoryContract(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.2.3"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "events"} {
		var out, logs bytes.Buffer
		path := filepath.Join(dir, format+".cdx.json")
		code := run(context.Background(), []string{"app", "--path", dir, "--ecosystem", "npm", "--output", path, "--verbose", "--log-format", format}, &out, &logs)
		if code != 0 || out.Len() != 0 {
			t.Fatalf("exit %d stdout %q logs %q", code, out.String(), logs.String())
		}
		data, err := os.ReadFile(path)
		if err != nil || !json.Valid(data) {
			t.Fatal("missing JSON inventory", err)
		}
		if !strings.Contains(logs.String(), "COLLECTING") {
			t.Fatal(logs.String())
		}
		if format == "events" {
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				if !strings.HasPrefix(line, "AWARELY_EVENT_V1 ") {
					t.Fatal(line)
				}
			}
		}
	}
}

func TestDocumentMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/demo":{"version":"1.0.0"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "local.cdx.json")
	args := []string{"app", "--path", dir, "--output", output}
	for _, bad := range []string{"", " ", "First\nLast", strings.Repeat("x", 121)} {
		var log bytes.Buffer
		if run(context.Background(), append(args, "--author", bad), &log, &log) != 2 {
			t.Fatal("accepted invalid author")
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Fatal("unexpected output")
		}
	}
	var log bytes.Buffer
	if code := run(context.Background(), append(args, "--author", "Team A"), &log, &log); code != 0 {
		t.Fatal(code, log.String())
	}
	if strings.Contains(log.String(), "Team A") {
		t.Fatal("logged author")
	}
	type entry struct{ Name, Version, Phase, Value string }
	type document struct {
		SerialNumber string
		Version      int
		Metadata     struct {
			Authors, Lifecycles, Properties []entry
			Tools                           struct{ Components []entry }
		}
	}
	read := func(p string) document {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var d document
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		if d.Version != 1 || !strings.HasPrefix(d.SerialNumber, "urn:uuid:") || len(d.Metadata.Lifecycles) != 1 || len(d.Metadata.Tools.Components) != 1 {
			t.Fatal(d)
		}
		if gen := d.Metadata.Tools.Components[0]; gen.Name != "awarely-scan" || gen.Version != version {
			t.Fatal(gen)
		}
		return d
	}
	first := read(output)
	if len(first.Metadata.Authors) != 1 || first.Metadata.Authors[0].Name != "Team A" || first.Metadata.Lifecycles[0].Phase != "pre-build" {
		t.Fatal(first)
	}
	secondPath := filepath.Join(dir, "normalized.cdx.json")
	// The first document explicitly declares incomplete composition.
	if code := run(context.Background(), []string{"import", "--input", output, "--output", secondPath}, &log, &log); code != 3 {
		t.Fatal(code, log.String())
	}
	second := read(secondPath)
	if second.SerialNumber == first.SerialNumber || len(second.Metadata.Authors) != 0 || second.Metadata.Lifecycles[0].Name != "CycloneDX normalization" {
		t.Fatal(second)
	}
	for _, p := range second.Metadata.Properties {
		if p.Name == "awarely:author-status" && p.Value == "not-declared" {
			return
		}
	}
	t.Fatal("missing explicit author status")
}
