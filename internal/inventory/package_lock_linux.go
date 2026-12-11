package inventory

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// dpkg locks may be unreadable by the service account. Match the kernel's
// lock table to the device and inode observed on this filesystem.
func packageTransactionActive() error {
	keys := map[string]bool{}
	for _, path := range []string{"/var/lib/dpkg/lock", "/var/lib/dpkg/lock-frontend", "/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock", "/usr/sysimage/rpm/.rpm.lock"} {
		st, err := os.Stat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.New("cannot inspect the package manager lock")
		}
		stat := st.Sys().(*syscall.Stat_t)
		dev := uint64(stat.Dev)
		major := (dev>>8)&0xfff | (dev>>32)&0xfffff000
		minor := dev&0xff | (dev>>12)&0xffffff00
		keys[fmt.Sprintf("%02x:%02x:%d", major, minor, stat.Ino)] = true
	}
	file, err := os.Open("/proc/locks")
	if err != nil {
		return errors.New("cannot inspect active package transactions")
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) >= 6 && parts[3] == "WRITE" && keys[parts[5]] {
			return errors.New("package manager is busy; retry after maintenance")
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	// A remaining dpkg journal means the status database is awaiting recovery.
	entries, err := os.ReadDir("/var/lib/dpkg/updates")
	if os.IsNotExist(err) || os.IsPermission(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err == nil {
			return errors.New("package database has pending updates")
		}
	}
	return nil
}
