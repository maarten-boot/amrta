// SPDX-License-Identifier: MIT

package backup_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/backup"
)

// changer rewrites a file in the after-read hook for the first n reads.
func changer(t *testing.T, target string, n int) (reads func() int) {
	t.Helper()
	var mu sync.Mutex
	count := 0
	t.Cleanup(backup.SetAfterRead(func(p string) {
		if p != target {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		count++
		if count <= n {
			must(t, os.WriteFile(p, []byte(strings.Repeat("v", count+1)), 0o644))
			ts := time.Unix(1_000_000+int64(count), 0)
			must(t, os.Chtimes(p, ts, ts))
		}
	}))
	return func() int { mu.Lock(); defer mu.Unlock(); return count }
}

// T-159 → S-1.10: a file changing during read is read again; the stable
// version is stored without warning (ADR-0007 C-1).
func TestChangeDuringReadRetry(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "v", "other": "o"})
	f := filepath.Join(src, "f")
	reads := changer(t, f, 2)
	r := newRepo(t)
	res, err := backup.Run(context.Background(), r, opts(r, src))
	must(t, err)
	if len(res.Warnings)+len(res.Errors) != 0 {
		t.Fatalf("warnings %v errors %v", res.Warnings, res.Errors)
	}
	if reads() != 3 {
		t.Errorf("read %d times, want 3", reads())
	}
	e := listSnapshot(t, r, res.Snapshot)[f]
	if e.Size != 3 || e.MtimeNs != time.Unix(1_000_002, 0).UnixNano() {
		t.Errorf("stored size %d mtime %d: not the last version", e.Size, e.MtimeNs)
	}
}

// T-159 → S-1.10, S-1.11: still changing after the retries → stored as last
// read, with a warning.
func TestChangeDuringReadGiveUp(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	writeFiles(t, src, map[string]string{"f": "v"})
	f := filepath.Join(src, "f")
	reads := changer(t, f, 100)
	r := newRepo(t)
	o := opts(r, src)
	o.Retries = 1
	res, err := backup.Run(context.Background(), r, o)
	must(t, err)
	if reads() != 2 || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Error(), "changed during read") {
		t.Fatalf("reads %d warnings %v", reads(), res.Warnings)
	}
	if _, ok := listSnapshot(t, r, res.Snapshot)[f]; !ok {
		t.Error("changing file not stored")
	}
	// Retries < 0: one read only.
	reads2 := changer(t, f, 100)
	o.Retries = -1
	res, err = backup.Run(context.Background(), r, o)
	must(t, err)
	if reads2() != 1 || len(res.Warnings) != 1 {
		t.Fatalf("no retries: reads %d warnings %v", reads2(), res.Warnings)
	}
}
