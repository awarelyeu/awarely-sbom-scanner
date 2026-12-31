package main

import (
	"context"
	"errors"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/openvex"
)

type claimComparison struct {
	Statement int    `json:"statementIndex"`
	Component int    `json:"componentIndex"`
	Scan      string `json:"scanStatus"`
	Conflict  bool   `json:"conflict"`
}

type reviewedVEX struct {
	*openvex.VerifiedVEX
	Assessments []api.Assessment  `json:"assessments"`
	Comparison  []claimComparison `json:"comparison"`
}

// Only validate and compare the selected files. Do not send information to
// Monitor, suppress scanner matches or infer a verdict for an advisory alias.
func compareVEX(ctx context.Context, sbom, report []byte, verified *openvex.VerifiedVEX) (*reviewedVEX, error) {
	snapshot, err := api.DecodeSnapshot(ctx, sbom)
	if err != nil {
		return nil, err
	}
	rows, err := api.Assess(ctx, snapshot, report)
	if err != nil {
		return nil, err
	}
	bom, err := inventory.DecodeCycloneDX(ctx, sbom)
	if err != nil || len(bom.Components) != len(rows) {
		return nil, errors.New("mismatched assessment")
	}
	indices := map[string]int{}
	type coordinate struct {
		i  int
		id string
	}
	hits := map[coordinate]string{}
	for i, c := range bom.Components {
		indices[c.PURL] = i
		for _, f := range rows[i].Findings {
			k := coordinate{i, f.ID}
			if hits[k] != "affected" {
				hits[k] = f.Status
			}
		}
	}
	out := &reviewedVEX{verified, rows, []claimComparison{}}
	for n, claim := range verified.Statements {
		i, ok := indices[claim.Product]
		if !ok {
			return nil, errors.New("unmatched assessment")
		}
		status := hits[coordinate{i, claim.ID}]
		if status == "" {
			status = "unknown"
			if rows[i].Status == "unevaluated" {
				status = "unevaluated"
			}
		}
		conflict := status == "affected" && (claim.Status == "not_affected" || claim.Status == "fixed")
		out.Comparison = append(out.Comparison, claimComparison{n, i, status, conflict})
	}
	return out, nil
}
