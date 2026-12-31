package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
	"io"
	"strings"
)

func review(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var input, report, output, target, policy string
	var accept bool
	bind := func(name string, v *string) {
		fs.Func(name, "", func(s string) error {
			if *v != "" || strings.TrimSpace(s) == "" {
				return errors.New("select each option once")
			}
			*v = s
			return nil
		})
	}
	bind("input", &input)
	switch args[0] {
	case "assess":
		bind("report", &report)
	case "inspect":
		bind("allow-licenses", &policy)
	case "convert":
		bind("output", &output)
		bind("to", &target)
		fs.BoolVar(&accept, "allow-loss", false, "")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || input == "" || args[0] == "assess" && report == "" || args[0] == "convert" && (output == "" || target == "" || !accept) {
		fmt.Fprintln(diagnostic, "Invalid options. Conversion requires --allow-loss. Only flat package identities and local dependency edges survive. Metadata, evidence and signatures are not carried over.")
		return 2
	}
	data, err := inventory.ReadSBOMFile(ctx, input)
	if err == nil {
		switch args[0] {
		case "assess":
			var snapshot api.Snapshot
			if snapshot, err = api.DecodeSnapshot(ctx, data); err == nil {
				if data, err = inventory.ReadSBOMFile(ctx, report); err == nil {
					var rows []api.Assessment
					if rows, err = api.Assess(ctx, snapshot, data); err == nil {
						err = json.NewEncoder(out).Encode(rows)
					}
				}
			}
		case "inspect":
			var q inventory.Quality
			if q, err = inventory.Inspect(ctx, data, policy); err == nil {
				err = json.NewEncoder(out).Encode(q)
				if err == nil && q.Policy == "fail" {
					return 1
				}
			}
		case "convert":
			if data, err = inventory.Convert(ctx, data, target, version); err == nil {
				fmt.Fprintln(diagnostic, "Lossy conversion. Only flat package names, versions, PURLs and local dependency edges survive. Recheck coverage, metadata, evidence and signatures.")
				err = safeio.WriteNew(output, data)
			}
		}
	}
	if err != nil {
		fmt.Fprintln(diagnostic, "Offline review failed.", err)
		return 2
	}
	return 0
}
