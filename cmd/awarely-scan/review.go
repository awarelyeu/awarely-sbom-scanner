package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/openvex"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
	"io"
	"strconv"
	"strings"
	"time"
)

func review(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var input, report, output, target, policy string
	var accept, expressions bool
	var required, age, vex, sig, pub, pin, author, trust string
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
		fs.BoolVar(&expressions, "license-expressions", false, "")
		bind("require", &required)
		bind("max-age-days", &age)
	case "vex":
		bind("vex", &vex)
		bind("report", &report)
		bind("trust-file", &trust)
		bind("signature", &sig)
		bind("public-key", &pub)
		bind("fingerprint", &pin)
		bind("author", &author)
		bind("max-age-days", &age)
	case "convert":
		bind("output", &output)
		bind("to", &target)
		fs.BoolVar(&accept, "allow-loss", false, "")
	}
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || input == "" || args[0] == "assess" && report == "" || args[0] == "convert" && (output == "" || target == "" || !accept) {
		fmt.Fprintln(diagnostic, "Invalid options. Conversion requires --allow-loss. Transfers flat package identities, SHA-2 hashes and local edges. Other metadata and signatures are lost.")
		return 2
	}
	days := 0
	if age != "" {
		n, e := strconv.Atoi(age)
		if e != nil || n < 1 || n > 3650 {
			fmt.Fprintln(diagnostic, "Expected 1 to 3650 days.")
			return 2
		}
		days = n
	}
	if args[0] == "vex" {
		if vex == "" || sig == "" || pub == "" || (trust == "" && (pin == "" || author == "")) || (trust != "" && (pin != "" || author != "")) {
			fmt.Fprintln(diagnostic, "Specify --vex, --signature, --public-key and either --trust-file or both --fingerprint and --author.")
			return 2
		}
		if days == 0 {
			days = 90
		}
	}
	data, err := inventory.ReadSBOMFile(ctx, input)
	if err == nil {
		switch args[0] {
		case "vex":
			var raw, signature, key []byte
			if raw, err = inventory.ReadSBOMFile(ctx, vex); err != nil {
				break
			}
			if signature, err = inventory.ReadSBOMFile(ctx, sig); err != nil {
				break
			}
			if key, err = inventory.ReadSBOMFile(ctx, pub); err != nil {
				break
			}
			now := time.Now()
			if trust != "" {
				var policyBytes []byte
				if policyBytes, err = inventory.ReadSBOMFile(ctx, trust); err != nil {
					break
				}
				if pin, author, err = openvex.TrustedIssuer(ctx, policyBytes, key, now); err != nil {
					break
				}
			}
			var verified *openvex.VerifiedVEX
			if verified, err = openvex.VerifyVEX(ctx, data, raw, signature, key, pin, author, days, now); err == nil {
				var result any = verified
				if report != "" {
					var r []byte
					if r, err = inventory.ReadSBOMFile(ctx, report); err != nil {
						break
					}
					if result, err = compareVEX(ctx, data, r, verified); err != nil {
						break
					}
				}
				err = json.NewEncoder(out).Encode(result)
				if err == nil && len(verified.Statements) == 0 {
					return 1
				}
			}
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
			if q, err = inventory.InspectLicenses(ctx, data, policy, required, days, time.Now(), expressions); err == nil {
				err = json.NewEncoder(out).Encode(q)
				if err == nil && q.Policy == "fail" {
					return 1
				}
			}
		case "convert":
			if data, err = inventory.Convert(ctx, data, target, version); err == nil {
				fmt.Fprintln(diagnostic, "Lossy conversion. Transfers flat package names, versions, PURLs, SHA-256/384/512 component hashes and local dependency edges. Recheck coverage, metadata, evidence and signatures.")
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
