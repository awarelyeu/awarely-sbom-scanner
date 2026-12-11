package automation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
)

const stateDir = "/var/lib/awarely-scan-sync"
const credentialsDir = "/etc/awarely-scan/automation"
const binaryDir = "/usr/local/sbin"
const workerName = "awarely-scan-sync"
const unitDir = "/etc/systemd/system"
const unit = "awarely-scan-sync"

func atomicFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".awarely-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func collect(ctx context.Context, version string, out io.Writer) error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" || os.Getenv("STATE_DIRECTORY") != stateDir {
		return errors.New("use automation run to start the installed service")
	}
	creds, err := serviceCredential(ctx, dir)
	if err == nil {
		err = syncHost(ctx, version, creds, out)
	}
	message := "OK"
	if err != nil {
		message = err.Error()
		var remote *api.RemoteError
		if errors.As(err, &remote) && remote.Status == 401 {
			message = "Scanner credential expired, revoked or invalid; rotate the credential for this source"
		}
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	if saveErr := atomicFile(filepath.Join(stateDir, "last-attempt"), []byte(stamp+" "+message+"\n"), 0600); saveErr != nil {
		return saveErr
	}
	return err
}

// systemd may use a root-owned credential file with a service-specific ACL.
func serviceCredential(ctx context.Context, dir string) (api.Credentials, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return api.Credentials{}, err
	}
	defer root.Close()
	b, err := safeio.ReadRegular(ctx, root, "scanner.json", 8192)
	if err != nil {
		return api.Credentials{}, err
	}
	return api.ReadCredentials(ctx, "-", bytes.NewReader(b))
}
func syncHost(ctx context.Context, version string, creds api.Credentials, out io.Writer) error {
	client := api.NewClient(creds)
	revision, err := client.SourceRevision(ctx)
	if err != nil {
		return err
	}
	result, err := inventory.Host(ctx, "/", "", true)
	if err != nil {
		return err
	}
	bom, err := inventory.Marshal(result, creds.SourceID, version, time.Now())
	if err != nil {
		return err
	}
	snapshot, err := api.DecodeSnapshot(ctx, bom)
	if err != nil {
		return err
	}
	snapshot.CollectorVersion = version
	raw, err := client.Sync(ctx, snapshot, revision, "", false)
	if err != nil {
		return err
	}
	var receipt struct {
		UpdatedAt string
		Revision  string
	}
	if err = json.Unmarshal(raw, &receipt); err != nil {
		return err
	}
	if _, err = time.Parse(time.RFC3339Nano, receipt.UpdatedAt); err != nil {
		return errors.New("receipt lacks a valid sync timestamp")
	}
	summary := fmt.Sprintf("%s application=%s source=%s revision=%s packages=%d kernel=%s collector=%s\n", receipt.UpdatedAt, creds.ApplicationID, creds.SourceID, receipt.Revision, len(snapshot.Components), snapshot.RunningKernel, version)
	if err = atomicFile(filepath.Join(stateDir, "last-success"), []byte(summary), 0600); err != nil {
		return err
	}
	fmt.Fprint(out, summary)
	return nil
}
