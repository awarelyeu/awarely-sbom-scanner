package automation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
)

//go:embed awarely-scan-sync.*
var units embed.FS

func systemctl(ctx context.Context, out, errOut io.Writer, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Stdout = out
	cmd.Stderr = errOut
	return cmd.Run()
}

func Run(ctx context.Context, args []string, version string, in io.Reader, out, errOut io.Writer) error {
	if runtime.GOOS != "linux" {
		return errors.New("automation requires a Linux host with systemd")
	}
	if len(args) == 1 && args[0] == "collect" {
		return collect(ctx, version, out)
	}
	if len(args) == 1 && args[0] == "status" {
		state, err := os.OpenRoot(stateDir)
		if err == nil {
			defer state.Close()
			for _, key := range []string{"last-success", "last-attempt"} {
				b, readErr := safeio.ReadRegular(ctx, state, key, 2048)
				if readErr == nil {
					fmt.Fprintf(out, "%s %s", key, b)
				} else if !os.IsNotExist(readErr) {
					fmt.Fprintf(out, "%s unavailable\n", key)
				}
			}
		} else if !os.IsNotExist(err) {
			fmt.Fprintln(out, "Use sudo to read the private sync history.")
		}
		if err := systemctl(ctx, out, errOut, "list-timers", "--all", "--no-pager", unit+".timer"); err != nil {
			return err
		}
		return systemctl(ctx, out, errOut, "is-enabled", unit+".path", unit+".timer")
	}
	if os.Geteuid() != 0 {
		return errors.New("use sudo to manage system-wide inventory automation")
	}
	if len(args) == 1 && args[0] == "run" {
		return systemctl(ctx, out, errOut, "start", unit+".service")
	}
	if len(args) == 1 && args[0] == "disable" {
		if err := systemctl(ctx, out, errOut, "disable", "--now", unit+".path", unit+".timer"); err != nil {
			return err
		}
		return systemctl(ctx, out, errOut, "stop", unit+".service")
	}
	if len(args) != 3 || args[0] != "enable" || args[1] != "--credentials" {
		return errors.New("usage: automation enable --credentials FILE | status | run | disable")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("systemd is not running")
	}
	creds, err := api.ReadCredentials(ctx, args[2], in)
	if err != nil {
		return err
	}
	// Check the source before changing any active installation.
	if _, err = api.NewClient(creds).SourceRevision(ctx); err != nil {
		return err
	}
	fmt.Fprintf(out, "Host inventory: application %s, source %s\n", creds.ApplicationID, creds.SourceID)
	if err = install(ctx, creds); err != nil {
		return err
	}
	if err = systemctl(ctx, out, errOut, "daemon-reload"); err != nil {
		return err
	}
	if err = systemctl(ctx, out, errOut, "start", unit+".service"); err != nil {
		return err
	}
	return systemctl(ctx, out, errOut, "enable", "--now", unit+".path", unit+".timer")
}

// All privileged writes are confined to root-owned, non-writable parent directories.
func privateParents(dir string, mode os.FileMode) error {
	if dir == "/" {
		return nil
	}
	parent := filepath.Dir(dir)
	if err := privateParents(parent, 0755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, mode); err != nil && !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe system directory %s", dir)
	}
	return nil
}
func install(ctx context.Context, c api.Credentials) error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{credentialsDir, 0700}, {binaryDir, 0755}, {unitDir, 0755}} {
		if err := privateParents(d.path, d.mode); err != nil {
			return err
		}
	}
	// Concurrent installers cannot interleave credentials, executable and unit files.
	lock, err := os.Open(credentialsDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another installation is in progress")
	}
	target := filepath.Join(credentialsDir, "scanner.json")
	if _, err = os.Lstat(target); err == nil {
		prior, err := api.ReadCredentials(ctx, target, nil)
		if err != nil {
			return err
		}
		if prior.SourceID != c.SourceID || prior.ApplicationID != c.ApplicationID || prior.APIURL != c.APIURL {
			return errors.New("existing automation belongs to a different source")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// The root-owned manifest allows verified upgrades while preserving local edits.
	manifestPath := filepath.Join(credentialsDir, "installed.json")
	prior := map[string]string{}
	saved, err := os.ReadFile(manifestPath)
	if err == nil {
		if err = json.Unmarshal(saved, &prior); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	current := map[string]string{}
	verify := func(path string, body []byte) error {
		sum := fmt.Sprintf("%x", sha256.Sum256(body))
		current[path] = sum
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe managed file: %s", path)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, body) && fmt.Sprintf("%x", sha256.Sum256(got)) != prior[path] {
			return fmt.Errorf("conflicting managed file: %s", path)
		}
		return nil
	}
	entries, err := units.ReadDir(".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(unitDir, name)
		want, err := units.ReadFile(name)
		if err != nil {
			return err
		}
		if err = verify(path, want); err != nil {
			return err
		}
	}
	binary, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	if err = verify(filepath.Join(binaryDir, workerName), binary); err != nil {
		return err
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		return err
	}

	if err = atomicFile(filepath.Join(binaryDir, workerName), binary, 0755); err != nil {
		return err
	}
	cfg, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err = atomicFile(target, cfg, 0600); err != nil {
		return err
	}
	for _, entry := range entries {
		body, err := units.ReadFile(entry.Name())
		if err != nil {
			return err
		}
		if err = atomicFile(filepath.Join(unitDir, entry.Name()), body, 0644); err != nil {
			return err
		}
	}
	return atomicFile(manifestPath, encoded, 0600)
}
