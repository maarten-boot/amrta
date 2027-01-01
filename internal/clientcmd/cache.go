// SPDX-License-Identifier: MIT

package clientcmd

import (
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/cache"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
)

// cacheDir returns the client cache dir for this repository, client key and
// chunk mode (ADR-0007 K-1): one cache per combination, since cached chunk
// refs are only valid for it.
func cacheDir(base string, r *repo.Repo, k *crypt.Keys, mode crypt.Mode) (string, error) {
	if base == "" {
		if os.Geteuid() == 0 {
			base = "/var/cache/amrta"
		} else {
			d, err := os.UserCacheDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(d, "amrta")
		}
	}
	id := clientID(k)
	m := "full"
	if mode == crypt.Shared {
		m = "shared"
	}
	return filepath.Join(base, hex.EncodeToString(r.Config().RepoID)+"-"+hex.EncodeToString(id[:8])+"-"+m), nil
}

// openCache opens the client cache; a cache that cannot be opened only
// costs speed, so it is reported and the backup goes on without it.
func (g *Globals) openCache(base string, r *repo.Repo, k *crypt.Keys, mode crypt.Mode) (*cache.Cache, string) {
	dir, err := cacheDir(base, r, k, mode)
	if err == nil {
		var c *cache.Cache
		if c, err = cache.Open(dir); err == nil {
			return c, dir
		}
	}
	g.warnf("warning: no cache: %v\n", err)
	return nil, dir
}

// maxParentScan bounds how many recent snapshots are opened to find one of
// this host.
const maxParentScan = 20

// findParent returns the newest snapshot of this client taken on host, for
// files the cache does not know (S-5.2), or nil.
func findParent(r *repo.Repo, k *crypt.Keys, host string) *backup.Parent {
	refs, err := ownSnapshots(r, k)
	if err != nil {
		return nil
	}
	for i := len(refs) - 1; i >= 0 && i >= len(refs)-maxParentScan; i-- {
		s, err := restore.LoadSnapshot(r, k, refs[i].ID)
		if err == nil && s.Hostname == host {
			return &backup.Parent{Src: r, Root: s.Root}
		}
	}
	return nil
}
