// SPDX-License-Identifier: MIT

package repo

import (
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/index"
	"github.com/maarten-boot/amrta/internal/pack"
)

// CheckReport is the result of Check.
type CheckReport struct {
	Packs    int
	Blocks   int
	Problems []string
}

// OK reports whether no problem was found.
func (c *CheckReport) OK() bool { return len(c.Problems) == 0 }

func (c *CheckReport) addf(format string, args ...any) {
	c.Problems = append(c.Problems, fmt.Sprintf(format, args...))
}

// Check verifies the repository without any client key (S-10.1): every pack
// file exists, matches its name, is sealed and intact; every record matches
// its index entry; every index entry points at a record; shared-mode chunk
// IDs equal BLAKE3 of their envelope; no unindexed pack files.
func (r *Repo) Check() (*CheckReport, error) {
	r.mu.Lock()
	packs := maps.Clone(r.packs)
	r.mu.Unlock()
	rep := &CheckReport{}

	// Index side: count blocks per pack.
	perPack := map[uint32]uint32{}
	err := r.idx.Blocks(func(id pack.ID, l index.Loc) error {
		rep.Blocks++
		if _, ok := packs[l.Pack]; !ok {
			rep.addf("block %s: unknown pack %d", id, l.Pack)
		}
		perPack[l.Pack]++
		return nil
	})
	if err != nil {
		return nil, err
	}

	files, err := r.packFiles()
	if err != nil {
		return nil, err
	}
	nums := slices.Sorted(maps.Keys(packs))
	for _, num := range nums {
		p := packs[num]
		rep.Packs++
		path := r.packPath(p.Name)
		delete(files, p.Name)
		info, entries, err := verifyPackFile(path, p.Name)
		if err != nil {
			rep.addf("pack %d %s: %v", num, path, err)
			continue
		}
		if info.Size != p.Size || info.Count != p.Count || info.Kind != p.Kind {
			rep.addf("pack %d: file size/count/kind %d/%d/%d, index %d/%d/%d", num, info.Size, info.Count, info.Kind, p.Size, p.Count, p.Kind)
		}
		if perPack[num] != p.Count {
			rep.addf("pack %d: index has %d blocks, pack %d", num, perPack[num], p.Count)
		}
		r.checkEntries(rep, num, path, entries)
	}
	for _, path := range files {
		rep.addf("unindexed pack file %s", path)
	}
	return rep, nil
}

func (r *Repo) checkEntries(rep *CheckReport, num uint32, path string, entries []pack.Entry) {
	f, err := os.Open(path) //nolint:gosec // path inside the repository
	if err != nil {
		rep.addf("pack %d: %v", num, err)
		return
	}
	defer func() { _ = f.Close() }()
	for _, e := range entries {
		l, ok, err := r.idx.Get(e.ID)
		switch {
		case err != nil:
			rep.addf("block %s: %v", e.ID, err)
			continue
		case !ok:
			rep.addf("pack %d: block %s not in index", num, e.ID)
			continue
		case l.Pack != num:
			continue // stored again elsewhere (duplicate); index points at the other copy
		case l.Entry(e.ID) != e:
			rep.addf("block %s: index %+v, pack %+v", e.ID, l, e)
			continue
		}
		if e.Type != pack.TypeChunk {
			continue
		}
		blob, err := pack.ReadRecord(f, e)
		if err != nil {
			rep.addf("block %s: %v", e.ID, err)
			continue
		}
		h, err := crypt.ParseHeader(blob)
		if err != nil {
			rep.addf("block %s: %v", e.ID, err)
			continue
		}
		if h.Mode == crypt.Shared {
			if err := crypt.VerifyShared(e.ID, blob); err != nil {
				rep.addf("block %s: %v", e.ID, err)
			}
		}
	}
}
