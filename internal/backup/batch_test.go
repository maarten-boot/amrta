// SPDX-License-Identifier: MIT

package backup_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/pack"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

// missCounter counts Missing calls and the IDs asked; the first call waits,
// so the chunk queue fills meanwhile.
type missCounter struct {
	Repo  *repo.Repo // named, not embedded: only Store methods go through
	delay time.Duration
	mu    sync.Mutex
	calls int
	asked map[crypt.BlockID]int
}

func (m *missCounter) Put(id crypt.BlockID, t pack.Type, blob []byte) (bool, error) {
	return m.Repo.Put(id, t, blob)
}

func (m *missCounter) AddSnapshot(c repo.ClientID, t time.Time, id, refList crypt.BlockID) error {
	return m.Repo.AddSnapshot(c, t, id, refList)
}

func (m *missCounter) Missing(ids []crypt.BlockID) ([]crypt.BlockID, error) {
	m.mu.Lock()
	m.calls++
	first := m.calls == 1
	for _, id := range ids {
		m.asked[id]++
	}
	m.mu.Unlock()
	if first {
		time.Sleep(m.delay)
	}
	return m.Repo.Missing(ids)
}

// T-179 → S-5.3: the dedup check is batched: one Missing call covers many
// chunks, each distinct ID is asked once per run, and duplicates in a batch
// are stored once.
func TestMissingBatched(t *testing.T) {
	src := t.TempDir()
	const distinct, dups = 300, 100
	for i := range distinct {
		must(t, os.WriteFile(filepath.Join(src, fmt.Sprintf("f%03d", i)), randData(2048, uint64(i)+1), 0o600))
	}
	same := randData(2048, 9999)
	for i := range dups {
		must(t, os.WriteFile(filepath.Join(src, fmt.Sprintf("d%03d", i)), same, 0o600))
	}
	r := newRepo(t)
	run := func(batch int) (*missCounter, *backup.Result) {
		t.Helper()
		defer backup.SetWorkerBatch(batch)()
		m := &missCounter{Repo: r, delay: 100 * time.Millisecond, asked: map[crypt.BlockID]int{}}
		o := opts(r, src)
		o.Workers = 1
		res, err := backup.Run(context.Background(), m, o)
		must(t, err)
		if len(res.Errors) != 0 {
			t.Fatalf("errors %v", res.Errors)
		}
		for id, n := range m.asked {
			if n != 1 {
				t.Fatalf("ID %x asked %d times", id[:4], n)
			}
		}
		if len(m.asked) != distinct+1 {
			t.Fatalf("asked %d IDs, want %d", len(m.asked), distinct+1)
		}
		return m, res
	}

	m, res := run(256)
	if res.Stats.NewChunks != distinct+1 {
		t.Fatalf("new chunks %d, want %d", res.Stats.NewChunks, distinct+1)
	}
	if m.calls*10 > distinct+dups {
		t.Fatalf("%d Missing calls for %d chunks: not batched", m.calls, distinct+dups)
	}
	dst, _ := restoreTo(t, r, res.Snapshot, restore.Options{})
	compare(t, src, filepath.Join(dst, src), distinct+dups)

	m, res = run(1) // no batching: still one ask per distinct ID, nothing new
	if res.Stats.NewChunks != 0 {
		t.Fatalf("second run stored %d chunks", res.Stats.NewChunks)
	}
	if m.calls != distinct+1 {
		t.Fatalf("batch 1: %d calls, want %d", m.calls, distinct+1)
	}
}
