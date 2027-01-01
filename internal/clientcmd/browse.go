// SPDX-License-Identifier: MIT

package clientcmd

import (
	"time"

	"github.com/maarten-boot/amrta/internal/browse"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/restore"
)

// FindCmd finds entries in snapshots (S-9.6).
type FindCmd struct {
	Patterns []string `arg:"" help:"Patterns (gitignore subset, snapshot paths)." placeholder:"PATTERN"`
	Snapshot []string `short:"s" help:"Search only this snapshot (repeatable; default: all of this client's)."`
}

type findHit struct {
	Snapshot string `json:"snapshot"`
	Time     string `json:"time"`
	Path     string `json:"path"`
	Type     string `json:"type"`
	Size     uint64 `json:"size"`
	Mtime    string `json:"mtime"`
}

// Run implements find.
func (c FindCmd) Run(g *Globals) error {
	pats, err := match.ParseAll(c.Patterns, "/")
	if err != nil {
		return usage("%v", err)
	}
	k, r, err := g.keysAndRepo()
	if err != nil {
		return err
	}
	defer k.Wipe()
	defer func() { _ = r.Close() }()
	var ids []crypt.BlockID
	if len(c.Snapshot) == 0 {
		refs, err := ownSnapshots(r, k)
		if err != nil {
			return err
		}
		for _, ref := range refs {
			ids = append(ids, ref.ID)
		}
	}
	for _, spec := range c.Snapshot {
		id, err := resolveSnapshot(r, k, spec)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	hits := []findHit{}
	for _, id := range ids {
		s, err := restore.LoadSnapshot(r, k, id)
		if err != nil {
			return err
		}
		when := time.Unix(0, s.TimeNs).Format("2006-01-02 15:04:05")
		err = browse.Find(r, k, s.Root, pats, func(p string, e *format.Entry) error {
			h := findHit{
				Snapshot: short(id), Time: when, Path: p, Type: e.Type.String(), Size: e.Size,
				Mtime: time.Unix(0, e.MtimeNs).Format(time.RFC3339),
			}
			if g.JSON {
				hits = append(hits, h)
			} else {
				g.printf("%s %s %s %8s %s\n", h.Snapshot[:8], when, modeString(*e), human(e.Size), p)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if g.JSON {
		return g.printJSON(hits)
	}
	return nil
}

// DiffCmd compares two snapshots (S-9.6).
type DiffCmd struct {
	A string `arg:"" help:"Old snapshot. ${snapshot_help}"`
	B string `arg:"" help:"New snapshot."`
}

type diffLine struct {
	Op   string `json:"op"`
	Path string `json:"path"`
	Type string `json:"type"`
}

// Run implements diff.
func (c DiffCmd) Run(g *Globals) error {
	k, r, err := g.keysAndRepo()
	if err != nil {
		return err
	}
	defer k.Wipe()
	defer func() { _ = r.Close() }()
	var roots [2]crypt.BlockID
	for i, spec := range []string{c.A, c.B} {
		id, err := resolveSnapshot(r, k, spec)
		if err != nil {
			return err
		}
		s, err := restore.LoadSnapshot(r, k, id)
		if err != nil {
			return err
		}
		roots[i] = s.Root
	}
	lines := []diffLine{}
	counts := map[browse.Op]int{}
	err = browse.Diff(r, k, roots[0], roots[1], func(ch browse.Change) error {
		e := ch.New
		if e == nil {
			e = ch.Old
		}
		counts[ch.Op]++
		if g.JSON {
			lines = append(lines, diffLine{Op: string(ch.Op), Path: ch.Path, Type: e.Type.String()})
		} else {
			g.printf("%c %s\n", ch.Op, ch.Path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if g.JSON {
		return g.printJSON(lines)
	}
	g.printf("%d added, %d removed, %d modified, %d metadata only\n",
		counts[browse.Added], counts[browse.Removed], counts[browse.Modified], counts[browse.Meta])
	return nil
}
