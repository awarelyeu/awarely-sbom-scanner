package automation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdCredentialACLAndFileType(t *testing.T) {
	dir := t.TempDir()
	data := "{\"schemaVersion\":1,\"applicationId\":\"app\",\"sourceId\":\"host\",\"apiUrl\":\"https://scanner.example\",\"token\":\"awscan_" + strings.Repeat("a", 32) + "_" + strings.Repeat("b", 43) + "\"}"
	path := filepath.Join(dir, "scanner.json")
	if err := os.WriteFile(path, []byte(data), 0440); err != nil {
		t.Fatal(err)
	}
	c, err := serviceCredential(context.Background(), dir)
	if err != nil || c.SourceID != "host" {
		t.Fatal("systemd credential unreadable", err)
	}
	if err = os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(path+".original", path); err != nil {
		t.Fatal(err)
	}
	if _, err = serviceCredential(context.Background(), dir); err == nil {
		t.Fatal("accepted a symlink")
	}
}
