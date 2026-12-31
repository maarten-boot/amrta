// SPDX-License-Identifier: MIT

package repo

import (
	"os"
	"sync"

	"lukechampine.com/blake3"
)

// asyncFile writes and hashes a pack file in its own goroutine, so Put only
// copies bytes while holding the repository lock (M2e profile). Writes are
// applied in order; the first error is kept and returned by finish.
type asyncFile struct {
	f    *os.File
	ch   chan []byte
	done chan struct{}
	h    *blake3.Hasher
	err  error
}

var asyncBufs = sync.Pool{New: func() any { b := make([]byte, 0, 1<<20); return &b }}

func newAsyncFile(f *os.File) *asyncFile {
	a := &asyncFile{f: f, ch: make(chan []byte, 8), done: make(chan struct{}), h: blake3.New(32, nil)}
	go a.loop()
	return a
}

func (a *asyncFile) loop() {
	defer close(a.done)
	for b := range a.ch {
		if a.err == nil {
			_, _ = a.h.Write(b)
			_, a.err = a.f.Write(b)
		}
		b = b[:0]
		asyncBufs.Put(&b)
	}
}

// Write queues a copy of p. Errors surface in finish.
func (a *asyncFile) Write(p []byte) (int, error) {
	bp, _ := asyncBufs.Get().(*[]byte)
	*bp = append((*bp)[:0], p...)
	a.ch <- *bp
	return len(p), nil
}

// finish waits for all writes and returns the BLAKE3-256 of the bytes
// written (the pack name) and the first write error.
func (a *asyncFile) finish() ([32]byte, error) {
	close(a.ch)
	<-a.done
	var name [32]byte
	copy(name[:], a.h.Sum(nil))
	return name, a.err
}
