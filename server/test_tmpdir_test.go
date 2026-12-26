package server

import (
	"os"
	"testing"
	"time"
)

// testTempDir creates a temporary directory whose cleanup tolerates background
// workers that may still be finishing a write when a test ends (e.g. transcript
// or archive goroutines). Go's t.TempDir fails the test on a transient
// "directory not empty" during RemoveAll; here cleanup retries briefly instead.
func testTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "artex-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		for i := 0; i < 200; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Leave the directory behind instead of failing the test on a cleanup
		// race with a detached worker.
		_ = os.RemoveAll(dir)
	})
	return dir
}
