// SPDX-License-Identifier: MIT

package clientcmd

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/maarten-boot/amrta/internal/backup"
	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/exitcode"
	"github.com/maarten-boot/amrta/internal/format"
	"github.com/maarten-boot/amrta/internal/index"
	"github.com/maarten-boot/amrta/internal/match"
	"github.com/maarten-boot/amrta/internal/refset"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/restore"
	"github.com/maarten-boot/amrta/internal/version"
)

// InitCmd creates a repository.
type InitCmd struct{}

// Run implements init.
func (InitCmd) Run(g *Globals) error {
	dir, err := g.repoDir()
	if err != nil {
		return err
	}
	if err := repo.Init(dir, format.NewConfig(repo.NewRepoID(), time.Now().UnixNano())); err != nil {
		return err
	}
	g.printf("created repository %s\n", dir)
	kp, err := g.keyPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(kp); errors.Is(err, os.ErrNotExist) {
		return createKey(g, kp)
	}
	g.printf("using existing key %s\n", kp)
	return nil
}

// KeyCmd groups key commands.
type KeyCmd struct {
	Init          KeyInitCmd          `cmd:"" help:"Create a new key (master key, passphrase, recovery key)."`
	Show          KeyShowCmd          `cmd:"" help:"Show client ID and public key."`
	AddPassphrase KeyAddPassphraseCmd `cmd:"" help:"Add another passphrase to the key."`
	Recover       KeyRecoverCmd       `cmd:"" help:"Unlock with the recovery key and set a new passphrase."`
}

// KeyInitCmd creates a key file.
type KeyInitCmd struct{}

// Run implements key init.
func (KeyInitCmd) Run(g *Globals) error {
	kp, err := g.keyPath()
	if err != nil {
		return err
	}
	return createKey(g, kp)
}

func createKey(g *Globals, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("key file %s already exists", path)
	}
	pass, err := g.newPassphrase()
	if err != nil {
		return err
	}
	defer clear(pass)
	mk, err := crypt.NewMasterKey()
	if err != nil {
		return err
	}
	defer mk.Wipe()
	kf := crypt.NewKeyFile()
	if err := kf.AddPassphrase(mk, pass, crypt.DefaultArgon2); err != nil {
		return err
	}
	rec, err := kf.AddRecovery(mk)
	if err != nil {
		return err
	}
	if err := saveKeyFile(path, kf, false); err != nil {
		return err
	}
	k := crypt.Derive(mk)
	defer k.Wipe()
	id := clientID(k)
	g.printf("created key %s\nclient ID: %s\n\n", path, hex.EncodeToString(id[:]))
	g.printf("RECOVERY KEY (write it down and keep it offline; it opens all your backups):\n\n    %s\n\n", rec)
	return nil
}

func clientID(k *crypt.Keys) repo.ClientID { return repo.ClientIDFromPublicKey(k.PublicKey()) }

// KeyShowCmd prints public key facts.
type KeyShowCmd struct{}

// Run implements key show.
func (KeyShowCmd) Run(g *Globals) error {
	k, err := g.keys()
	if err != nil {
		return err
	}
	defer k.Wipe()
	id := clientID(k)
	if g.JSON {
		return g.printJSON(map[string]string{"client_id": hex.EncodeToString(id[:]), "public_key": hex.EncodeToString(k.PublicKey())})
	}
	g.printf("client ID:  %s\npublic key: %s\n", hex.EncodeToString(id[:]), hex.EncodeToString(k.PublicKey()))
	return nil
}

// KeyAddPassphraseCmd adds a passphrase slot.
type KeyAddPassphraseCmd struct {
	NewPasswordFile string `help:"File whose first line is the new passphrase (default: prompt)."`
}

// Run implements key add-passphrase.
func (c KeyAddPassphraseCmd) Run(g *Globals) error {
	path, err := g.keyPath()
	if err != nil {
		return err
	}
	kf, err := loadKeyFile(path)
	if err != nil {
		return err
	}
	pass, err := g.passphrase("Current passphrase")
	if err != nil {
		return err
	}
	mk, err := kf.Unlock(pass)
	clear(pass)
	if err != nil {
		return fmt.Errorf("unlock: %w (wrong passphrase?)", err)
	}
	defer mk.Wipe()
	return setPassphrase(g, path, kf, mk, c.NewPasswordFile)
}

func setPassphrase(g *Globals, path string, kf *crypt.KeyFile, mk crypt.MasterKey, newFile string) error {
	ng := *g
	ng.PasswordFile = newFile
	np, err := ng.newPassphrase()
	if err != nil {
		return err
	}
	defer clear(np)
	if err := kf.AddPassphrase(mk, np, crypt.DefaultArgon2); err != nil {
		return err
	}
	if err := saveKeyFile(path, kf, true); err != nil {
		return err
	}
	g.printf("passphrase added to %s\n", path)
	return nil
}

// KeyRecoverCmd unlocks with the recovery key and adds a new passphrase.
type KeyRecoverCmd struct {
	RecoveryKeyFile string `required:"" help:"File holding the recovery key text."`
	NewPasswordFile string `help:"File whose first line is the new passphrase (default: prompt)."`
}

// Run implements key recover.
func (c KeyRecoverCmd) Run(g *Globals) error {
	path, err := g.keyPath()
	if err != nil {
		return err
	}
	kf, err := loadKeyFile(path)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(c.RecoveryKeyFile)
	if err != nil {
		return err
	}
	mk, err := kf.UnlockRecovery(strings.TrimSpace(string(text)))
	if err != nil {
		return err
	}
	defer mk.Wipe()
	return setPassphrase(g, path, kf, mk, c.NewPasswordFile)
}

// BackupCmd backs up paths.
type BackupCmd struct {
	Paths    []string `arg:"" help:"Paths to back up." type:"path"`
	Shared   bool     `help:"Store chunks in shared mode (deduplicated across clients) instead of full (private)."`
	Tag      []string `help:"Tag the snapshot (repeatable)."`
	Hostname string   `help:"Hostname to record (default: this host)."`
	Atime    bool     `help:"Record access times (off by default; see Spec S-1.4)."`

	Exclude        []string `short:"e" help:"Exclude paths matching PATTERN (gitignore subset, repeatable)." placeholder:"PATTERN"`
	ExcludeFile    []string `help:"Read exclude patterns from FILE, one per line (repeatable)." type:"existingfile" placeholder:"FILE"`
	IgnoreFileName string   `default:".amrtaignore" help:"Per-directory exclude file name; empty to disable."`
	ExcludeCaches  bool     `help:"Skip the contents of directories holding a valid CACHEDIR.TAG."`
	CrossFS        bool     `name:"cross-file-systems" short:"x" help:"Descend into other file systems below a start point (default: stay on one)."`
	Retries        int      `default:"3" help:"Re-read a file that changes while read up to N times, then store the last read with a warning."`
	CacheDir       string   `env:"AMRTA_CACHE_DIR" help:"Client cache base dir (default: ~/.cache/amrta, root: /var/cache/amrta)." type:"path"`
	NoCache        bool     `help:"Read every file: use neither the cache nor the previous snapshot."`
}

// walkerRules compiles the exclude options (ADR-0007 W-2).
func (c BackupCmd) walkerRules() (match.Set, error) {
	set, err := match.ParseAll(c.Exclude, "/")
	if err != nil {
		return nil, usage("%v", err)
	}
	for _, name := range c.ExcludeFile {
		f, err := os.Open(name) //nolint:gosec // user-named pattern file
		if err != nil {
			return nil, usage("%v", err)
		}
		s, err := match.ReadFrom(f, "/", name)
		_ = f.Close()
		if err != nil {
			return nil, usage("%v", err)
		}
		set = append(set, s...)
	}
	return set, nil
}

// Run implements backup.
func (c BackupCmd) Run(g *Globals) error {
	excludes, err := c.walkerRules()
	if err != nil {
		return err
	}
	k, err := g.keys()
	if err != nil {
		return err
	}
	defer k.Wipe()
	r, err := g.openRepo(false)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := backup.Options{
		Keys: k, Config: r.Config(), Paths: c.Paths, Tags: c.Tag, Hostname: c.Hostname,
		Program: version.Version, Atime: c.Atime,
		Excludes: excludes, IgnoreFile: c.IgnoreFileName, ExcludeCaches: c.ExcludeCaches, CrossFS: c.CrossFS,
		Retries: retries(c.Retries), SkipPaths: realPaths(r.Dir()),
	}
	if c.Shared {
		o.Mode = crypt.Shared
	}
	// The cache base dir is never backed up, with or without --no-cache
	// (ADR-0007 W-1; crosscheck 2027-01-01-01 M-5).
	if dir, err := cacheDir(c.CacheDir, r, k, o.Mode); err == nil {
		o.SkipPaths = append(o.SkipPaths, realPaths(filepath.Dir(dir))...)
		o.RunDir = filepath.Dir(dir) // referenced-ID run files (ADR-0008 Q-3)
	}
	if !c.NoCache {
		if cc, _ := g.openCache(c.CacheDir, r, k, o.Mode); cc != nil {
			defer func() { _ = cc.Close() }()
			o.Cache = cc
		}
		host := o.Hostname
		if host == "" {
			host, _ = os.Hostname()
		}
		o.Parent = findParent(r, k, host)
	}
	res, err := backup.Run(ctx, r, o)
	if err != nil {
		return err
	}
	if err := r.Close(); err != nil {
		return err
	}
	for _, e := range res.Errors {
		g.warnf("skipped: %v\n", e)
	}
	for _, e := range res.Warnings {
		g.warnf("warning: %v\n", e)
	}
	if g.JSON {
		if err := g.printJSON(map[string]any{
			"snapshot": res.Snapshot.String(), "stats": res.Stats, "errors": len(res.Errors), "warnings": len(res.Warnings),
			"cached": res.Cached,
		}); err != nil {
			return err
		}
	} else {
		s := res.Stats
		g.printf("snapshot %s saved\n%d files (%d unchanged), %d dirs, %s, %d new chunks, %s added, %d errors\n",
			short(res.Snapshot), s.Files, res.Cached, s.Dirs, human(s.Bytes), s.NewChunks, human(s.NewBytes), s.Errors)
	}
	if len(res.Errors)+len(res.Warnings) > 0 {
		return partial(fmt.Errorf("%d entries skipped, %d warnings", len(res.Errors), len(res.Warnings)))
	}
	return nil
}

// retries maps the CLI value (0 = none) to backup.Options (0 = default).
func retries(n int) int {
	if n <= 0 {
		return -1
	}
	return n
}

// realPaths returns each path made absolute, and also with symlinks
// resolved when that differs, so the walker recognises it either way.
func realPaths(paths ...string) []string {
	var out []string
	for _, p := range paths {
		if a, err := filepath.Abs(p); err == nil {
			out = append(out, a)
			if r, err := filepath.EvalSymlinks(a); err == nil && r != a {
				out = append(out, r)
			}
		}
	}
	return out
}

func short(id crypt.BlockID) string { return id.String()[:16] }

func human(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// SnapshotsCmd lists snapshots.
type SnapshotsCmd struct{}

type snapshotInfo struct {
	ID       string       `json:"id"`
	Time     time.Time    `json:"time"`
	Hostname string       `json:"hostname"`
	Paths    []string     `json:"paths"`
	Tags     []string     `json:"tags,omitempty"`
	Stats    format.Stats `json:"stats"`
}

// Run implements snapshots.
func (SnapshotsCmd) Run(g *Globals) error {
	k, r, err := g.keysAndRepo()
	if err != nil {
		return err
	}
	defer k.Wipe()
	defer func() { _ = r.Close() }()
	refs, err := ownSnapshots(r, k)
	if err != nil {
		return err
	}
	var list []snapshotInfo
	for _, ref := range refs {
		s, err := restore.LoadSnapshot(r, k, ref.ID)
		if err != nil {
			return fmt.Errorf("snapshot %x: %w", ref.ID, err)
		}
		info := snapshotInfo{ID: crypt.BlockID(ref.ID).String(), Time: time.Unix(0, s.TimeNs), Hostname: s.Hostname, Tags: s.Tags, Stats: s.Stats}
		for _, p := range s.Paths {
			info.Paths = append(info.Paths, string(p))
		}
		list = append(list, info)
	}
	if g.JSON {
		if list == nil {
			list = []snapshotInfo{}
		}
		return g.printJSON(list)
	}
	for _, s := range list {
		g.printf("%s  %s  %-12s %10s  %s\n", s.ID[:16], s.Time.Format("2006-01-02 15:04:05"), s.Hostname, human(s.Stats.Bytes), strings.Join(s.Paths, " "))
	}
	return nil
}

func (g *Globals) keysAndRepo() (*crypt.Keys, *repo.Repo, error) {
	k, err := g.keys()
	if err != nil {
		return nil, nil, err
	}
	r, err := g.openRepo(true)
	if err != nil {
		k.Wipe()
		return nil, nil, err
	}
	return k, r, nil
}

func ownSnapshots(r *repo.Repo, k *crypt.Keys) ([]index.SnapshotRef, error) {
	id := clientID(k)
	return r.Snapshots(&id)
}

// snapshotHelp describes the snapshot argument forms (S-9.3).
const snapshotHelp = "Snapshot: 'latest', ID prefix (≥ 4 hex digits), or local date/time YYYY-MM-DD[THH:MM[:SS]] (newest snapshot at or before it; a date alone means end of that day)."

// dateLayouts are accepted snapshot date forms, local time.
var dateLayouts = []struct {
	layout string
	span   time.Duration // end of the period the form names
}{
	{"2006-01-02T15:04:05", time.Second},
	{"2006-01-02T15:04", time.Minute},
	{"2006-01-02", 24 * time.Hour},
}

// resolveSnapshot accepts "latest", a unique hex prefix (≥ 4 digits) or a
// date/time (S-9.3).
func resolveSnapshot(r *repo.Repo, k *crypt.Keys, spec string) (crypt.BlockID, error) {
	refs, err := ownSnapshots(r, k)
	if err != nil {
		return crypt.BlockID{}, err
	}
	return pickSnapshot(refs, spec, time.Local)
}

// pickSnapshot resolves spec against refs (oldest first).
func pickSnapshot(refs []index.SnapshotRef, spec string, loc *time.Location) (crypt.BlockID, error) {
	if len(refs) == 0 {
		return crypt.BlockID{}, errors.New("no snapshots for this client")
	}
	if spec == "latest" {
		return refs[len(refs)-1].ID, nil
	}
	if strings.Contains(spec, "-") {
		for _, d := range dateLayouts {
			t, err := time.ParseInLocation(d.layout, spec, loc)
			if err != nil {
				continue
			}
			end := t.Add(d.span).UnixNano() // exclusive
			if d.span == 24*time.Hour {
				end = t.AddDate(0, 0, 1).UnixNano() // DST-safe day end
			}
			for i := len(refs) - 1; i >= 0; i-- {
				if refs[i].TimeNs < end {
					return refs[i].ID, nil
				}
			}
			return crypt.BlockID{}, fmt.Errorf("no snapshot at or before %s", spec)
		}
		return crypt.BlockID{}, usage("snapshot %q: date must be YYYY-MM-DD[THH:MM[:SS]]", spec)
	}
	spec = strings.ToLower(spec)
	if len(spec) < 4 {
		return crypt.BlockID{}, usage("snapshot %q: give 'latest', a date, or at least 4 hex digits", spec)
	}
	var found []crypt.BlockID
	for _, ref := range refs {
		if strings.HasPrefix(crypt.BlockID(ref.ID).String(), spec) {
			found = append(found, ref.ID)
		}
	}
	switch len(found) {
	case 0:
		return crypt.BlockID{}, fmt.Errorf("snapshot %q not found", spec)
	case 1:
		return found[0], nil
	}
	return crypt.BlockID{}, usage("snapshot %q is ambiguous (%d matches)", spec, len(found))
}

// LsCmd lists snapshot entries.
type LsCmd struct {
	Snapshot string `arg:"" help:"${snapshot_help}"`
	Path     string `arg:"" optional:"" default:"/" help:"Directory or file inside the snapshot."`
}

// Run implements ls.
func (c LsCmd) Run(g *Globals) error {
	k, r, err := g.keysAndRepo()
	if err != nil {
		return err
	}
	defer k.Wipe()
	defer func() { _ = r.Close() }()
	id, err := resolveSnapshot(r, k, c.Snapshot)
	if err != nil {
		return err
	}
	s, err := restore.LoadSnapshot(r, k, id)
	if err != nil {
		return err
	}
	return lsTree(g, r, k, s.Root, "/", filepath.Clean("/"+c.Path))
}

// lsTree prints entries of tree id (at dir) that are at or below want.
func lsTree(g *Globals, r *repo.Repo, k *crypt.Keys, id crypt.BlockID, dir, want string) error {
	t, err := restore.LoadTree(r, k, id)
	if err != nil {
		return err
	}
	for _, e := range t.Entries {
		p := filepath.Join(dir, string(e.Name))
		inside := want == "/" || p == want || strings.HasPrefix(p, want+"/")
		above := strings.HasPrefix(want, p+"/")
		if !inside && !above {
			continue
		}
		if inside {
			g.printf("%s %8s %s %s\n", modeString(e), human(e.Size), time.Unix(0, e.MtimeNs).Format("2006-01-02 15:04"), p)
		}
		if e.Type == format.TypeDir {
			if err := lsTree(g, r, k, e.Subtree, p, want); err != nil {
				return err
			}
		}
	}
	return nil
}

func modeString(e format.Entry) string {
	var t fs.FileMode
	switch e.Type {
	case format.TypeDir:
		t = fs.ModeDir
	case format.TypeSymlink:
		t = fs.ModeSymlink
	case format.TypeChar:
		t = fs.ModeDevice | fs.ModeCharDevice
	case format.TypeBlock:
		t = fs.ModeDevice
	case format.TypeFIFO:
		t = fs.ModeNamedPipe
	case format.TypeSocket:
		t = fs.ModeSocket
	}
	return (t | fs.FileMode(e.Mode&0o777)).String()
}

// RestoreCmd restores a snapshot.
type RestoreCmd struct {
	Snapshot  string `arg:"" help:"${snapshot_help}"`
	Target    string `required:"" short:"t" type:"path" help:"Directory to restore into (absolute paths are recreated below it)."`
	Overwrite bool   `xor:"existing" help:"Replace existing entries (a directory is never replaced by a file)."`
	Skip      bool   `name:"skip-existing" xor:"existing" help:"Keep existing entries as they are."`
	Changed   bool   `name:"only-changed" xor:"existing" help:"Replace existing entries unless type, size and mtime match."`

	Include      []string `short:"i" placeholder:"PATTERN" help:"Restore only paths matching PATTERN (gitignore subset, snapshot paths; a matching dir selects all below). Repeatable."`
	Exclude      []string `short:"e" placeholder:"PATTERN" help:"Leave out paths matching PATTERN. Repeatable."`
	DryRun       bool     `short:"n" help:"Show what would be done; write nothing."`
	NumericOwner bool     `help:"Set owners by recorded uid/gid only (default: recorded name if it exists here). Owners are set only as root."`
	Yes          bool     `short:"y" help:"Do not ask before restoring into / (S-9.1)."`
}

// confirmRoot asks before a restore into / (S-9.1): --yes, or "yes" typed
// on a terminal. Without a terminal and without --yes it is a usage error.
func confirmRoot(g *Globals, target string, yes, dryRun bool) error {
	abs, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	if abs != "/" || yes || dryRun {
		return nil
	}
	f, ok := g.stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) { //nolint:gosec // fd fits int
		return usage("restore into / needs --yes (stdin is not a terminal)")
	}
	return askYes(g, f)
}

// askYes prompts on stderr and accepts only the word "yes".
func askYes(g *Globals, in io.Reader) error {
	g.warnf("Restore into / and change the running system? Type yes: ")
	line, _ := bufio.NewReader(in).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return usage("restore into / not confirmed")
	}
	return nil
}

func (c RestoreCmd) options(k *crypt.Keys) (restore.Options, error) {
	o := restore.Options{Keys: k, DryRun: c.DryRun, NumericOwner: c.NumericOwner}
	switch {
	case c.Overwrite:
		o.Existing = restore.Overwrite
	case c.Skip:
		o.Existing = restore.Skip
	case c.Changed:
		o.Existing = restore.Changed
	}
	var err error
	if o.Include, err = match.ParseAll(c.Include, "/"); err != nil {
		return o, usage("%v", err)
	}
	if o.Exclude, err = match.ParseAll(c.Exclude, "/"); err != nil {
		return o, usage("%v", err)
	}
	return o, nil
}

// Run implements restore.
func (c RestoreCmd) Run(g *Globals) error {
	k, r, err := g.keysAndRepo()
	if err != nil {
		return err
	}
	defer k.Wipe()
	defer func() { _ = r.Close() }()
	id, err := resolveSnapshot(r, k, c.Snapshot)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o, err := c.options(k)
	if err != nil {
		return err
	}
	if err := confirmRoot(g, c.Target, c.Yes, c.DryRun); err != nil {
		return err
	}
	var actions []restore.Action
	if c.DryRun {
		o.OnAction = func(a restore.Action) {
			if g.JSON {
				actions = append(actions, a)
			} else {
				g.printf("%-9s %s\n", a.Op, a.Path)
			}
		}
	}
	res, err := restore.Restore(ctx, r, id, c.Target, o)
	if err != nil {
		return err
	}
	if c.DryRun && g.JSON {
		if err := g.printJSON(map[string]any{"actions": actions}); err != nil {
			return err
		}
		return exitFor(res)
	}
	verb := "restored"
	if c.DryRun {
		verb = "would restore"
	}
	return report(g, verb, res)
}

func report(g *Globals, verb string, res *restore.Result) error {
	exists := false
	for _, e := range res.Errors {
		g.warnf("error: %v\n", e)
		exists = exists || errors.Is(e.Err, restore.ErrExists)
	}
	if exists {
		g.warnf("hint: existing entries are kept; use --overwrite, --skip-existing or --only-changed\n")
	}
	for _, e := range res.Warnings {
		g.warnf("warning: %v\n", e)
	}
	if g.JSON {
		if err := g.printJSON(map[string]any{
			"files": res.Files, "dirs": res.Dirs, "bytes": res.Bytes, "skipped": res.Skipped, "linked": res.Linked,
			"errors": len(res.Errors), "warnings": len(res.Warnings),
		}); err != nil {
			return err
		}
	} else {
		g.printf("%s %d files, %d dirs, %s; %d skipped, %d errors, %d warnings\n",
			verb, res.Files, res.Dirs, human(res.Bytes), res.Skipped, len(res.Errors), len(res.Warnings))
	}
	return exitFor(res)
}

// exitFor: failed entries are errors (exit 2, S-4.7), warnings partial (1).
func exitFor(res *restore.Result) error {
	if len(res.Errors) > 0 {
		return &exitError{code: exitcode.Error, err: fmt.Errorf("%d entries failed", len(res.Errors))}
	}
	if len(res.Warnings) > 0 {
		return partial(fmt.Errorf("%d warnings", len(res.Warnings)))
	}
	return nil
}

// CheckCmd checks the repository.
type CheckCmd struct {
	ReadData       bool   `help:"Also decrypt and verify every block of this client's snapshots (needs the key)."`
	ReadDataSubset string `placeholder:"N%" help:"With --read-data: check only about N% of chunks, chosen by block ID (same chunks each run)."`
	Snapshot       string `arg:"" optional:"" help:"With --read-data: only this snapshot. ${snapshot_help}"`
}

// Run implements check.
func (c CheckCmd) Run(g *Globals) error {
	r, err := g.openRepo(true)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	rep, err := r.Check()
	if err != nil {
		return err
	}
	for _, p := range rep.Problems {
		g.warnf("problem: %s\n", p)
	}
	g.printf("checked %d packs, %d blocks: %d problems\n", rep.Packs, rep.Blocks, len(rep.Problems))
	failed := !rep.OK()
	// Every snapshot's RefList: parts, order, count, blocks present (ADR-0008).
	snaps, err := r.Snapshots(nil)
	if err != nil {
		return err
	}
	bad := 0
	for _, s := range snaps {
		if _, err := refset.Verify(r, s.RefList, s.ID); err != nil {
			g.warnf("problem: snapshot %s: %v\n", short(s.ID), err)
			bad++
		}
	}
	g.printf("checked %d reflists: %d problems\n", len(snaps), bad)
	failed = failed || bad > 0
	subset, err := parsePercent(c.ReadDataSubset)
	if err != nil {
		return err
	}
	if c.ReadDataSubset != "" && !c.ReadData {
		return usage("--read-data-subset needs --read-data")
	}
	if c.ReadData {
		k, err := g.keys()
		if err != nil {
			return err
		}
		defer k.Wipe()
		var ids []crypt.BlockID
		if c.Snapshot != "" {
			id, err := resolveSnapshot(r, k, c.Snapshot)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		} else {
			refs, err := ownSnapshots(r, k)
			if err != nil {
				return err
			}
			for _, ref := range refs {
				ids = append(ids, ref.ID)
			}
		}
		for _, id := range ids {
			res, err := restore.Verify(context.Background(), r, id, restore.Options{Keys: k, Subset: subset})
			if err != nil {
				g.warnf("snapshot %s: %v\n", short(id), err)
				failed = true
				continue
			}
			for _, e := range res.Errors {
				g.warnf("snapshot %s: %v\n", short(id), e)
			}
			failed = failed || len(res.Errors) > 0
			g.printf("snapshot %s: %d files, %s verified, %d errors\n", short(id), res.Files, human(res.Bytes), len(res.Errors))
		}
	} else if c.Snapshot != "" {
		return usage("snapshot argument needs --read-data")
	}
	if failed {
		return &exitError{code: exitcode.Error, err: errors.New("check found problems")}
	}
	return nil
}

// parsePercent parses "N%" or "N" with 1 ≤ N ≤ 100; "" is 0 (all).
func parsePercent(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSuffix(s, "%"))
	if err != nil || n < 1 || n > 100 {
		return 0, usage("percentage %q: give 1%%..100%%", s)
	}
	return n, nil
}
