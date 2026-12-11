package inventory

import (
	"context"
	"errors"
	"os"
	"regexp"
	"runtime"
	"strings"
	"syscall"
)

var kernelRelease = regexp.MustCompile(`^[0-9][A-Za-z0-9._+~-]{0,99}$`)

func ValidKernel(s string) bool { return kernelRelease.MatchString(s) }

// A mounted root or an image has no observable running kernel of its own.
func Host(ctx context.Context, path, selection string, all bool) (Result, error) {
	if runtime.GOOS != "linux" || path != "/" {
		return collectHost(ctx, path, selection, all)
	}
	before, err := hostFiles()
	if err != nil {
		return Result{}, err
	}
	r, err := collectHost(ctx, path, selection, all)
	if err != nil {
		return Result{}, err
	}
	after, err := hostFiles()
	if err != nil {
		return Result{}, err
	}
	if before != after {
		return Result{}, errors.New("package database changed during collection; retry after maintenance")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return Result{}, errors.New("cannot read running kernel release")
	}
	r.RunningKernel = strings.TrimSpace(string(kernel))
	if !ValidKernel(r.RunningKernel) {
		return Result{}, errors.New("invalid running kernel release")
	}
	return r, nil
}

type fileStamp struct {
	device, inode uint64
	size, mtime   int64
}

var packageFiles = [...]string{
	"/var/lib/dpkg/status",
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite-wal", "/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite-wal",
	"/usr/sysimage/rpm/rpmdb.sqlite", "/usr/sysimage/rpm/rpmdb.sqlite-wal",
}

func hostFiles() ([len(packageFiles)]fileStamp, error) {
	var stamps [len(packageFiles)]fileStamp
	if err := packageTransactionActive(); err != nil {
		return stamps, err
	}
	for i, name := range packageFiles {
		info, err := os.Stat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return stamps, errors.New("cannot inspect package database")
		}
		st := info.Sys().(*syscall.Stat_t)
		stamps[i] = fileStamp{uint64(st.Dev), st.Ino, info.Size(), info.ModTime().UnixNano()}
	}
	return stamps, nil
}
