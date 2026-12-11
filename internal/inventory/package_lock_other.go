//go:build !linux

package inventory

func packageTransactionActive() error { return nil }
