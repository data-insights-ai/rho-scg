package testutil

import (
	"runtime"
	"testing"
)

// Home makes dir the user's home for the test, on every system.
func Home(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// NeedsUnix skips a test that Windows cannot run, for the reason given.
func NeedsUnix(t *testing.T, why string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("not on Windows: " + why)
	}
}
