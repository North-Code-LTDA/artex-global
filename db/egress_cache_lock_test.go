package db

import (
	"sync"
	"testing"
	"time"
)

func (c *egressPolicyCache) lockCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.locks)
}

func TestP10EgressTaskLocksPrunedWhenIdle(t *testing.T) {
	c := &egressPolicyCache{entries: map[int64]egressCacheEntry{}}
	// Many one-shot tasks must leave no idle lock entries behind.
	for i := int64(1); i <= 5000; i++ {
		unlock := c.taskLock(i)
		unlock()
	}
	if got := c.lockCount(); got != 0 {
		t.Fatalf("idle task locks leaked: %d", got)
	}
	// Same-task callers serialize; unlock removes entry once last waiter leaves.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unlock1 := c.taskLock(42)
	go func() {
		unlock2 := c.taskLock(42)
		close(entered)
		unlock2()
	}()
	select {
	case <-entered:
		t.Fatal("second acquisition did not wait for the first holder")
	case <-time.After(30 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	unlock1()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("second acquisition did not proceed after unlock")
	}
	// Wait briefly for the goroutine's unlock closure to run.
	deadline := time.Now().Add(2 * time.Second)
	for c.lockCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := c.lockCount(); got != 0 {
		t.Fatalf("lock entry not pruned after all holders finished: %d", got)
	}
	_ = release
}
