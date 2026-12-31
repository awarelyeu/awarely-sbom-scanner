package inventory

import "strings"

const (
	installedInventory = "Installed package inventory"
	normalization      = "CycloneDX normalization"
)

func knownType(value string) string {
	switch value {
	case "source", "build", "analysed", "deployed", "runtime":
		return value
	}
	return "unknown"
}

// A phase is not enough to prove either binary analysis or runtime observation.
// Keep only a single consistent declaration, never arbitrary producer text.
func declaredType(metadata object, props []Property) string {
	declared := ""
	for _, p := range props {
		if p.Name != "awarely:sbom-type" {
			continue
		}
		if declared != "" {
			return "unknown"
		}
		declared = knownType(p.Value)
	}
	phases, ok := arrayField(metadata, "lifecycles")
	if !ok || len(phases) > 1 {
		return "unknown"
	}
	if len(phases) == 0 {
		return knownType(declared)
	}
	item, ok := phases[0].(object)
	if !ok {
		return "unknown"
	}
	_, hasPhase := item["phase"]
	_, hasName := item["name"]
	if hasPhase == hasName {
		return "unknown"
	}
	var inferred string
	if hasPhase {
		switch stringField(item, "phase") {
		case "pre-build":
			inferred = "source"
		case "build":
			inferred = "build"
		case "post-build":
			if declared == "analysed" {
				return declared
			}
			return "unknown"
		case "operations":
			if declared == "deployed" || declared == "runtime" {
				return declared
			}
			return "unknown"
		default:
			return "unknown"
		}
	} else {
		switch name := stringField(item, "name"); name {
		case normalization:
			return knownType(declared)
		case installedInventory:
			inferred = "deployed"
		default:
			inferred = knownType(strings.ToLower(name))
		}
	}
	if declared != "" && declared != inferred {
		return "unknown"
	}
	return inferred
}

// SBOMType separates what was collected locally from an imported assertion.
// A managed directory scan can contain a mix of manifests and built files.
func (r Result) SBOMType() (kind, origin string) {
	switch r.Lifecycle {
	case Lifecycle{Phase: "pre-build"}:
		return "source", "collection"
	case Lifecycle{Name: installedInventory}:
		return "deployed", "collection"
	case Lifecycle{Name: normalization}:
		return knownType(r.importedType), "import"
	default:
		return "unknown", "collection"
	}
}

// TypeLabel is for local, human-readable summaries only.
func (r Result) TypeLabel() string {
	kind, origin := r.SBOMType()
	if origin == "import" {
		return kind + " (imported, unverified)"
	}
	if kind == "deployed" {
		return "deployed (installed packages only, release contents and runtime use unverified)"
	}
	return kind
}
