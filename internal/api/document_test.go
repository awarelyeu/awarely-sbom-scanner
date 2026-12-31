package api

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
)

func TestDocumentMetadataIsLocal(t *testing.T) {
	component, err := inventory.NewComponent("npm", "demo", "1.2.3", "resolved-lockfile", nil)
	if err != nil {
		t.Fatal(err)
	}
	component.Manufacturer = &inventory.Organization{Name: "Local Maker"}
	component.Supplier = &inventory.Organization{Name: "Local Supplier"}
	component.CPE = "cpe:2.3:a:vendor:demo:1.2.3:*:*:*:*:*:*:*"
	component.ExternalReferences = []inventory.Distribution{{Type: "distribution", URL: "https://registry.npmjs.org/demo/-/demo-1.2.3.tgz"}}
	r := inventory.Result{Components: []inventory.Component{component}, Author: "Local author", SyftVersion: "1.2.3", Lifecycle: inventory.Lifecycle{Name: "Syft directory scan"}}
	when := time.Date(2026, 10, 1, 1, 30, 0, 0, time.FixedZone("local", 2*60*60))
	data, err := inventory.Marshal(r, "sample", "test", when)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Metadata struct {
			Timestamp string
			Tools     struct {
				Components []struct{ Name, Version string }
			}
		}
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	tools := bom.Metadata.Tools.Components
	if bom.Metadata.Timestamp != "2026-09-30T23:30:00Z" || len(tools) != 2 || tools[1].Name != "syft" || tools[1].Version != "1.2.3" {
		t.Fatal(bom)
	}
	legacy := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"properties":[{"name":"awarely:coverage","value":"complete-for-selected-inputs"}]},"components":[{"type":"library","name":"demo","version":"1.2.3","purl":"pkg:npm/demo@1.2.3","properties":[{"name":"awarely:evidence","value":"resolved-lockfile"}]}]}`)
	before, err := DecodeSnapshot(context.Background(), legacy)
	if err != nil {
		t.Fatal(err)
	}
	after, err := DecodeSnapshot(context.Background(), data)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("metadata changed API snapshot", err)
	}
}
