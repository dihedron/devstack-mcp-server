//go:build !linux

package config

import "errors"

// noDumps: the system configuration is supported on Linux only.
func noDumps() error { return errors.New("the system configuration is supported on Linux only") }
