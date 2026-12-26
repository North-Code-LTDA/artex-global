package sandbox

import (
	"os"
	"testing"
)

// TestMain enables the same helper dispatch that cmd/artex/main.go uses at the
// top of main(), so integration tests can spawn this test binary as
// `_sandbox-launcher`, `_sandbox-inner` and `_sandbox-bridge`.
func TestMain(m *testing.M) {
	if handled, code := HandleHelperArgs(os.Args); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
