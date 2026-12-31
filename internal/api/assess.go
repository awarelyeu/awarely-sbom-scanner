package api

import (
	"context"
	"encoding/json"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
)

type Finding struct {
	ID                   string          `json:"id"`
	Precision            string          `json:"precision"`
	Status               string          `json:"status"`
	DistributionEvidence json.RawMessage `json:"distributionEvidence,omitempty"`
}
type Assessment struct {
	Index    int       `json:"componentIndex"`
	Status   string    `json:"status"`
	Gap      string    `json:"unevaluatedReason,omitempty"`
	Findings []Finding `json:"findings"`
}

// Assess uses the online check contract, including exact submitted identity,
// version and distribution evidence. Absence of matches is not a negative VEX.
func Assess(ctx context.Context, s Snapshot, report []byte) ([]Assessment, error) {
	if err := inventory.ValidateCheck(ctx, report); err != nil {
		return nil, err
	}
	if _, err := validateResult(ctx, s, report); err != nil {
		return nil, err
	}
	var v struct {
		Matches []struct {
			ID         string `json:"cveId"`
			Components []struct {
				Index                int `json:"componentIndex"`
				Precision            string
				DistributionEvidence json.RawMessage
			}
		}
		Coverage struct {
			Unevaluated []struct {
				Index  int `json:"componentIndex"`
				Reason string
			}
		}
	}
	if err := json.Unmarshal(report, &v); err != nil {
		return nil, err
	}
	out := make([]Assessment, len(s.Components))
	for i := range out {
		out[i] = Assessment{Index: i, Status: "unknown", Findings: []Finding{}}
	}
	for _, u := range v.Coverage.Unevaluated {
		out[u.Index].Status = "unevaluated"
		out[u.Index].Gap = u.Reason
	}
	for _, m := range v.Matches {
		for _, c := range m.Components {
			a := &out[c.Index]
			status := "unknown"
			if c.Precision == "version" && s.Components[c.Index].Version != "" {
				status = "affected"
				a.Status = status
			}
			a.Findings = append(a.Findings, Finding{m.ID, c.Precision, status, c.DistributionEvidence})
		}
	}
	return out, nil
}
