package api

import (
	"bytes"
	"context"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"testing"
	"time"
)

func TestKernelMetadata(t *testing.T) {
	for _, release := range []string{"", "7.0.0-1018-aws"} {
		b, err := inventory.Marshal(inventory.Result{RunningKernel: release}, "host", "test", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		s, err := DecodeSnapshot(context.Background(), b)
		if err != nil || s.RunningKernel != release {
			t.Fatalf("kernel %q: %v", release, err)
		}
		if release != "" {
			for _, bad := range []string{"7.0 bad", "bad", "<kernel>"} {
				if _, err := DecodeSnapshot(context.Background(), bytes.ReplaceAll(b, []byte(release), []byte(bad))); err == nil {
					t.Fatal("accepted invalid kernel")
				}
			}
		}
	}
}
