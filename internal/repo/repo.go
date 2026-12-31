// SPDX-License-Identifier: MIT

// Package repo is a repository directory: config, pack files and index
// (ADR-0006). It is the storage of the local backend (M2) and of amrta-server
// (M4). It never sees keys: blobs arrive sealed.
package repo

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lukechampine.com/blake3"

	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/index"
	"github.com/maarten-boot/amrta/internal/pack"
)

// Layout names inside the repository directory (ADR-0006 P-1).
const (
	configFile = "config"
	lockFile   = "lock"
	packsDir   = "packs"
	tmpDir     = "tmp"
	indexDir   = "index"
	packExt    = ".pack"
)

// Errors.
var (
	ErrLocked   = errors.New("repo: locked by another process")
	ErrNotFound = errors.New("repo: block not found")
	ErrConfig   = errors.New("repo: invalid config file")
	ErrExists   = errors.New("repo: directory not empty")
	ErrReadOnly = errors.New("repo: opened read-only")
)

// ClientID is how snapshot refs name a client.
type ClientID = [index.ClientIDSize]byte

// ClientIDFromPublicKey derives a client ID: first 16 bytes of SHA-256(pub).
func ClientIDFromPublicKey(pub []byte) ClientID {
	s := sha256.Sum256(pub)
	return ClientID(s[:index.ClientIDSize])
}

// Options configure Open.
type Options struct {
	ReadOnly   bool
	TargetSize int64 // pack size at which a pack is sealed; default pack.TargetSize
}

// Repo is an open repository. Methods are safe for concurrent use.
type Repo struct {
	dir    string
	cfg    *format.Config
	idx    index.Store
	lock   *os.File
	ro     bool
	target int64

	mu      sync.Mutex
	writers [3]*packWriter // by pack.Kind
	pending map[pack.ID]struct{}
	packs   map[uint32]index.PackInfo
	files   *fileCache
	closed  bool

	// Background sealing (writer only): packs in flight, first error.
	sealQ      chan *packWriter
	sealerDone chan struct{}
	stopOnce   sync.Once
	inflight   int
	sealed     *sync.Cond
	sealErr    error
	commitGen  atomic.Uint64 // bumped after each pack commit
	shut       atomic.Bool   // set by Close before the index is closed

	// Warnings found while opening (damaged or foreign files left in place).
	Warnings []string

	// afterRename is a test hook between pack rename and index commit.
	afterRename func() error
}

type packWriter struct {
	f    *os.File
	af   *asyncFile
	w    *pack.Writer
	path string
}

// Init creates a repository in dir (which must be absent or empty).
func Init(dir string, cfg *format.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return fmt.Errorf("%w: %s", ErrExists, dir)
	}
	for _, d := range []string{dir, filepath.Join(dir, packsDir), filepath.Join(dir, tmpDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("repo: %w", err)
		}
	}
	b, err := format.Marshal(cfg)
	if err != nil {
		return err
	}
	sum := blake3.Sum256(b)
	if err := writeFileSync(filepath.Join(dir, configFile), append(b, sum[:]...)); err != nil {
		return err
	}
	if err := writeFileSync(filepath.Join(dir, lockFile), nil); err != nil {
		return err
	}
	idx, err := index.Open(filepath.Join(dir, indexDir), index.Options{})
	if err != nil {
		return err
	}
	if err := idx.Close(); err != nil {
		return err
	}
	return syncDir(dir)
}

// NewRepoID returns 16 random bytes for a new repository.
func NewRepoID() []byte {
	b := make([]byte, format.RepoIDSize)
	_, _ = rand.Read(b)
	return b
}

// Open opens the repository in dir and locks it (one process at a time). A
// writer cleans unfinished packs and re-indexes sealed packs missing from the
// index (ADR-0006 P-5).
func Open(dir string, o Options) (*Repo, error) {
	lf, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR, 0) //nolint:gosec // repository path chosen by the operator
	if err != nil {
		return nil, fmt.Errorf("repo: open %s: %w", dir, err)
	}
	// Exclusive for readers too: Pebble locks its directory even read-only
	// (ADR-0006 P-7).
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // fd fits int
		_ = lf.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", ErrLocked, dir)
		}
		return nil, fmt.Errorf("repo: lock: %w", err)
	}
	r := &Repo{
		dir: dir, lock: lf, ro: o.ReadOnly, target: o.TargetSize,
		pending: map[pack.ID]struct{}{}, packs: map[uint32]index.PackInfo{}, files: newFileCache(64),
	}
	if r.target <= 0 {
		r.target = pack.TargetSize
	}
	r.sealed = sync.NewCond(&r.mu)
	if err := r.open(); err != nil {
		r.release()
		return nil, err
	}
	return r, nil
}

func (r *Repo) open() error {
	cfg, err := readConfig(filepath.Join(r.dir, configFile))
	if err != nil {
		return err
	}
	r.cfg = cfg
	if !r.ro {
		if err := r.cleanTmp(); err != nil {
			return err
		}
	}
	r.idx, err = index.Open(filepath.Join(r.dir, indexDir), index.Options{ReadOnly: r.ro})
	if err != nil {
		return err
	}
	if err := r.idx.Packs(func(p index.PackInfo) error { r.packs[p.Num] = p; return nil }); err != nil {
		return err
	}
	if r.ro {
		return nil
	}
	if err := r.reindexOrphans(); err != nil {
		return err
	}
	r.sealQ, r.sealerDone = make(chan *packWriter, 4), make(chan struct{})
	go r.sealer()
	return nil
}

// stopSealer drains and stops the sealer goroutine (idempotent).
func (r *Repo) stopSealer() {
	if r.sealQ == nil {
		return
	}
	r.stopOnce.Do(func() {
		close(r.sealQ)
		<-r.sealerDone
	})
}

func readConfig(path string) (*format.Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path inside the repository
	if err != nil {
		return nil, fmt.Errorf("repo: %w", err)
	}
	if len(b) < 32 {
		return nil, fmt.Errorf("%w: too short", ErrConfig)
	}
	body, sum := b[:len(b)-32], b[len(b)-32:]
	want := blake3.Sum256(body)
	if subtle.ConstantTimeCompare(sum, want[:]) != 1 {
		return nil, fmt.Errorf("%w: checksum mismatch", ErrConfig)
	}
	cfg, err := format.UnmarshalConfig(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return cfg, nil
}

// Config returns the repository configuration. Do not modify.
func (r *Repo) Config() *format.Config { return r.cfg }

// Dir returns the repository directory.
func (r *Repo) Dir() string { return r.dir }

func (r *Repo) cleanTmp() error {
	d := filepath.Join(r.dir, tmpDir)
	ents, err := os.ReadDir(d)
	if err != nil {
		return fmt.Errorf("repo: %w", err)
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(d, e.Name())); err != nil {
			return fmt.Errorf("repo: clean tmp: %w", err)
		}
	}
	return nil
}

func (r *Repo) packPath(name [32]byte) string {
	h := hex.EncodeToString(name[:])
	return filepath.Join(r.dir, packsDir, h[:2], h+packExt)
}

// packFiles lists sealed pack files by name.
func (r *Repo) packFiles() (map[[32]byte]string, error) {
	out := map[[32]byte]string{}
	root := filepath.Join(r.dir, packsDir)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		base := strings.TrimSuffix(d.Name(), packExt)
		raw, herr := hex.DecodeString(base)
		if !strings.HasSuffix(d.Name(), packExt) || herr != nil || len(raw) != 32 || p != r.packPath([32]byte(raw)) {
			r.Warnings = append(r.Warnings, "foreign file in packs: "+p)
			return nil
		}
		out[[32]byte(raw)] = p
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("repo: list packs: %w", err)
	}
	return out, nil
}

func (r *Repo) reindexOrphans() error {
	files, err := r.packFiles()
	if err != nil {
		return err
	}
	known := map[[32]byte]bool{}
	for _, p := range r.packs {
		known[p.Name] = true
	}
	for name, path := range files {
		if known[name] {
			continue
		}
		info, entries, err := verifyPackFile(path, name)
		if err != nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("unindexed damaged pack %s: %v", path, err))
			continue
		}
		info.Num = r.idx.NextPackNum()
		info.CreatedNs = time.Now().UnixNano()
		if err := r.idx.Commit(info, entries); err != nil {
			return err
		}
		r.packs[info.Num] = info
		r.Warnings = append(r.Warnings, "re-indexed pack "+path)
	}
	return nil
}

// verifyPackFile hashes and scans a pack file; it must be sealed, intact and
// named by its content.
func verifyPackFile(path string, name [32]byte) (index.PackInfo, []pack.Entry, error) {
	f, err := os.Open(path) //nolint:gosec // path inside the repository
	if err != nil {
		return index.PackInfo{}, nil, err
	}
	defer func() { _ = f.Close() }()
	h := blake3.New(32, nil)
	size, err := f.WriteTo(h)
	if err != nil {
		return index.PackInfo{}, nil, err
	}
	if [32]byte(h.Sum(nil)) != name {
		return index.PackInfo{}, nil, errors.New("content does not match pack name")
	}
	res, err := pack.Scan(f, size)
	if err != nil {
		return index.PackInfo{}, nil, err
	}
	if res.Err != nil {
		return index.PackInfo{}, nil, res.Err
	}
	if !res.Sealed {
		return index.PackInfo{}, nil, errors.New("pack not sealed")
	}
	return index.PackInfo{Name: name, Size: uint64(size), Kind: res.Kind, Count: uint32(len(res.Entries))}, res.Entries, nil //nolint:gosec // size ≤ pack.MaxSize
}

// Close seals and commits open packs, then closes the repository.
func (r *Repo) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	var err error
	if !r.ro {
		err = r.Flush()
	}
	r.mu.Lock()
	r.closed = true
	r.shut.Store(true)
	r.mu.Unlock()
	r.stopSealer()
	if cerr := r.idx.Close(); err == nil {
		err = cerr
	}
	r.idx = nil
	r.release()
	return err
}

// release closes files and the index if still open (failed Open) and drops the lock.
func (r *Repo) release() {
	r.stopSealer()
	r.files.close()
	if r.idx != nil {
		_ = r.idx.Close()
		r.idx = nil
	}
	_ = syscall.Flock(int(r.lock.Fd()), syscall.LOCK_UN) //nolint:gosec // fd fits int
	_ = r.lock.Close()
}

func writeFileSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path inside the repository
	if err != nil {
		return fmt.Errorf("repo: %w", err)
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("repo: write %s: %w", path, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // repository directory
	if err != nil {
		return fmt.Errorf("repo: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("repo: sync %s: %w", dir, err)
	}
	return nil
}
