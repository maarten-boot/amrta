// SPDX-License-Identifier: MIT

package clientcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/exitcode"
	"github.com/maarten-boot/amrta/internal/index"
)

type env struct {
	t        *testing.T
	dir      string
	repo     string
	key      string
	pw       string
	src      string
	baseArgs []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d := t.TempDir()
	e := &env{t: t, dir: d, repo: filepath.Join(d, "repo"), key: filepath.Join(d, "cfg", "key"), pw: filepath.Join(d, "pw"), src: filepath.Join(d, "src")}
	t.Setenv("XDG_CACHE_HOME", filepath.Join(d, "xdg-cache")) // never the user's real cache
	write(t, e.pw, "correct horse\n")
	write(t, filepath.Join(e.src, "a.txt"), "hello")
	write(t, filepath.Join(e.src, "sub", "b.txt"), strings.Repeat("data ", 10000))
	e.baseArgs = []string{"--repo", e.repo, "--key-file", e.key, "--password-file", e.pw}
	return e
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// run executes the CLI and checks the exit code.
func (e *env) run(code int, args ...string) (string, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	got := Run(append(append([]string{}, e.baseArgs...), args...), strings.NewReader(""), &out, &errb)
	if got != code {
		e.t.Fatalf("amrta %v: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", args, got, code, out.String(), errb.String())
	}
	return out.String(), errb.String()
}

// T-139: CLI end to end on a temp repo; T-101 exit codes.
func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	out, _ := e.run(exitcode.OK, "init")
	if !strings.Contains(out, "RECOVERY KEY") {
		t.Fatalf("init output:\n%s", out)
	}
	rec := regexp.MustCompile(`(?m)^\s+([A-Z2-7]{5}(-[A-Z2-7]{5})+)\s*$`).FindStringSubmatch(out)
	if rec == nil {
		t.Fatalf("no recovery key in:\n%s", out)
	}
	if fi, err := os.Stat(e.key); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi, err)
	}

	out, _ = e.run(exitcode.OK, "backup", e.src)
	if !strings.Contains(out, "2 files") {
		t.Fatalf("backup output:\n%s", out)
	}
	out, _ = e.run(exitcode.OK, "--json", "backup", "--shared", "--tag", "t1", e.src)
	var br struct {
		Snapshot string
		Stats    struct{ NewChunks uint64 }
	}
	if err := json.Unmarshal([]byte(out), &br); err != nil || len(br.Snapshot) != 64 {
		t.Fatalf("backup json %q: %v", out, err)
	}

	out, _ = e.run(exitcode.OK, "--json", "snapshots")
	var snaps []snapshotInfo
	if err := json.Unmarshal([]byte(out), &snaps); err != nil || len(snaps) != 2 || snaps[1].ID != br.Snapshot || snaps[1].Tags[0] != "t1" {
		t.Fatalf("snapshots %q: %v", out, err)
	}
	out, _ = e.run(exitcode.OK, "snapshots")
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("snapshots text:\n%s", out)
	}

	out, _ = e.run(exitcode.OK, "ls", br.Snapshot[:8], filepath.Join(e.src, "sub"))
	if !strings.Contains(out, "sub/b.txt") || strings.Contains(out, "a.txt") {
		t.Fatalf("ls output:\n%s", out)
	}

	target := filepath.Join(e.dir, "out")
	e.run(exitcode.OK, "restore", "latest", "--target", target)
	b, err := os.ReadFile(filepath.Join(target, e.src, "sub", "b.txt"))
	if err != nil || len(b) != 50000 {
		t.Fatalf("restored file: %v", err)
	}
	e.run(exitcode.Error, "restore", "latest", "--target", target) // exists
	e.run(exitcode.OK, "--json", "restore", "latest", "--target", target, "--overwrite")

	out, _ = e.run(exitcode.OK, "check", "--read-data")
	if strings.Count(out, "0 errors") != 2 {
		t.Fatalf("check output:\n%s", out)
	}
	if !regexp.MustCompile(`checked [1-9][0-9]* reflists: 0 problems`).MatchString(out) { // T-188
		t.Fatalf("reflist check missing:\n%s", out)
	}
	if runs, _ := os.ReadDir(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "amrta", "runs")); len(runs) != 0 {
		t.Errorf("run dirs left in the cache base: %v", runs) // ADR-0008 Q-3
	}
	e.run(exitcode.OK, "check", "--read-data", "latest")
	e.run(exitcode.OK, "check", "--read-data", "--read-data-subset=10%", time.Now().Format("2006-01-02"))
	e.run(exitcode.Usage, "check", "--read-data-subset=10%")
	e.run(exitcode.Usage, "check", "--read-data", "--read-data-subset=0")
	e.run(exitcode.Error, "ls", "2000-01-01")
	e.run(exitcode.Usage, "ls", "2000-1-1")
	e.run(exitcode.Usage, "check", "latest")

	// Key management.
	out, _ = e.run(exitcode.OK, "--json", "key", "show")
	if !strings.Contains(out, "client_id") {
		t.Fatalf("key show: %s", out)
	}
	e.run(exitcode.OK, "key", "show")
	pw2 := filepath.Join(e.dir, "pw2")
	write(t, pw2, "second phrase")
	e.run(exitcode.OK, "key", "add-passphrase", "--new-password-file", pw2)
	e.baseArgs[5] = pw2
	e.run(exitcode.OK, "snapshots")
	recFile := filepath.Join(e.dir, "rec")
	write(t, recFile, rec[1]+"\n")
	pw3 := filepath.Join(e.dir, "pw3")
	write(t, pw3, "third phrase")
	e.run(exitcode.OK, "key", "recover", "--recovery-key-file", recFile, "--new-password-file", pw3)
	e.baseArgs[5] = pw3
	e.run(exitcode.OK, "snapshots")
}

// T-101: exit codes per scenario.
func TestExitCodes(t *testing.T) {
	e := newEnv(t)
	var out, errb bytes.Buffer
	if c := Run([]string{"--version"}, nil, &out, &errb); c != exitcode.OK || !strings.Contains(out.String(), "amrta") {
		t.Fatalf("--version: %d %q", c, out.String())
	}
	if c := Run([]string{"--help"}, nil, &out, &errb); c != exitcode.OK {
		t.Fatalf("--help: %d", c)
	}
	if c := Run(nil, nil, &out, &errb); c != exitcode.Usage {
		t.Fatalf("no args: %d", c)
	}
	e.run(exitcode.Usage, "frobnicate")
	e.run(exitcode.Usage, "backup") // missing paths
	e.run(exitcode.Error, "snapshots")
	e.run(exitcode.OK, "init")
	e.run(exitcode.Error, "init") // exists
	e.run(exitcode.Error, "key", "init")
	e.run(exitcode.Error, "ls", "latest") // no snapshots
	e.run(exitcode.OK, "backup", e.src)
	e.run(exitcode.Usage, "ls", "ab")
	e.run(exitcode.Error, "ls", "ffffffff")

	// Partial: an unreadable file and a missing path → exit 1, snapshot saved.
	if os.Geteuid() != 0 {
		write(t, filepath.Join(e.src, "secret"), "x")
		_ = os.Chmod(filepath.Join(e.src, "secret"), 0)
		_, errOut := e.run(exitcode.Partial, "backup", e.src)
		if !strings.Contains(errOut, "skipped") {
			t.Fatalf("stderr: %s", errOut)
		}
	}

	// Wrong passphrase.
	bad := filepath.Join(e.dir, "bad")
	write(t, bad, "wrong")
	e.baseArgs[5] = bad
	_, errOut := e.run(exitcode.Error, "snapshots")
	if !strings.Contains(errOut, "wrong passphrase") {
		t.Fatalf("stderr: %s", errOut)
	}

	// No repo / no passphrase source.
	var o2, e2 bytes.Buffer
	if c := Run([]string{"--key-file", e.key, "snapshots"}, strings.NewReader(""), &o2, &e2); c != exitcode.Usage {
		t.Fatalf("no passphrase source: %d %s", c, e2.String())
	}
	if c := Run([]string{"init"}, strings.NewReader(""), &o2, &e2); c != exitcode.Usage {
		t.Fatalf("no repo: %d", c)
	}
}

func TestCheckDetectsDamage(t *testing.T) {
	e := newEnv(t)
	e.run(exitcode.OK, "init")
	e.run(exitcode.OK, "backup", e.src)
	var packs []string
	_ = filepath.Walk(filepath.Join(e.repo, "packs"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			packs = append(packs, p)
		}
		return nil
	})
	b, _ := os.ReadFile(packs[0])
	b[20] ^= 1
	_ = os.WriteFile(packs[0], b, 0o600)
	_, errOut := e.run(exitcode.Error, "check")
	if !strings.Contains(errOut, "problem:") {
		t.Fatalf("stderr: %s", errOut)
	}
}

func TestHelpers(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 30: "5.0 GiB"} {
		if got := human(n); got != want {
			t.Errorf("human(%d) = %q, want %q", n, got, want)
		}
	}
	d := t.TempDir()
	write(t, filepath.Join(d, "crlf"), "pass\r\nrest")
	if b, err := readSecretFile(filepath.Join(d, "crlf")); err != nil || string(b) != "pass" {
		t.Fatalf("readSecretFile = %q %v", b, err)
	}
	t.Setenv("XDG_CONFIG_HOME", d)
	g := &Globals{}
	if p, err := g.keyPath(); err != nil || p != filepath.Join(d, "amrta", "key") {
		t.Fatalf("keyPath = %q %v", p, err)
	}
}

// T-147 → S-9.3: snapshot by latest, ID prefix or date/time.
func TestPickSnapshot(t *testing.T) {
	loc := time.FixedZone("x", 3600)
	at := func(s string) int64 {
		tm, err := time.ParseInLocation("2006-01-02T15:04:05", s, loc)
		if err != nil {
			t.Fatal(err)
		}
		return tm.UnixNano()
	}
	refs := []index.SnapshotRef{
		{ID: crypt.BlockID{0xaa, 1}, TimeNs: at("2026-12-30T10:00:00")},
		{ID: crypt.BlockID{0xbb, 2}, TimeNs: at("2026-12-31T09:30:00")},
		{ID: crypt.BlockID{0xbb, 3}, TimeNs: at("2026-12-31T23:59:59")},
	}
	for spec, want := range map[string]byte{
		"latest": 3, "aa01": 1, "BB03": 3,
		"2026-12-30": 1, "2026-12-31": 3, "2027-05-01": 3,
		"2026-12-31T09:29": 1, "2026-12-31T09:30": 2, "2026-12-31T09:30:00": 2, "2026-12-31T12:00": 2,
	} {
		id, err := pickSnapshot(refs, spec, loc)
		if err != nil || id[1] != want {
			t.Errorf("%q: %x %v, want #%d", spec, id[:2], err, want)
		}
	}
	for _, spec := range []string{"2026-12-29", "bb", "bb0", "bb00", "2026-13-01", "31-12-2026", "cc00"} {
		if _, err := pickSnapshot(refs, spec, loc); err == nil {
			t.Errorf("%q accepted", spec)
		}
	}
	if _, err := pickSnapshot(nil, "latest", loc); err == nil {
		t.Error("empty list accepted")
	}
	for s, want := range map[string]int{"": 0, "5%": 5, "100": 100} {
		if n, err := parsePercent(s); err != nil || n != want {
			t.Errorf("parsePercent(%q) = %d %v", s, n, err)
		}
	}
	for _, s := range []string{"0%", "101%", "x%", "-1"} {
		if _, err := parsePercent(s); err == nil {
			t.Errorf("parsePercent(%q) accepted", s)
		}
	}
}

// T-154 → S-1.2: backup exclude flags; a repository inside a start point is
// never backed up (ADR-0007 W-1, W-2).
func TestBackupExcludes(t *testing.T) {
	e := newEnv(t)
	e.repo = filepath.Join(e.src, "repo")
	e.baseArgs[1] = e.repo
	e.run(exitcode.OK, "init")
	write(t, filepath.Join(e.src, "x.log"), "log")
	write(t, filepath.Join(e.src, "sub", "y.tmp"), "tmp")
	write(t, filepath.Join(e.src, "sub", ".amrtaignore"), "*.txt\n")
	pats := filepath.Join(e.dir, "pats")
	write(t, pats, "# comment\n*.tmp\n")
	e.run(exitcode.OK, "backup", "--exclude", "*.log", "--exclude-file", pats, e.src)
	out, _ := e.run(exitcode.OK, "ls", "latest", e.src)
	for _, want := range []string{"a.txt", "sub"} {
		if !strings.Contains(out, want) {
			t.Errorf("ls: %s missing:\n%s", want, out)
		}
	}
	for _, bad := range []string{"x.log", "repo"} {
		if strings.Contains(out, bad) {
			t.Errorf("ls: %s not excluded:\n%s", bad, out)
		}
	}
	out, _ = e.run(exitcode.OK, "ls", "latest", filepath.Join(e.src, "sub"))
	if strings.Contains(out, "y.tmp") || strings.Contains(out, "b.txt") || !strings.Contains(out, ".amrtaignore") {
		t.Errorf("ls sub:\n%s", out)
	}
	// Disable the ignore file: b.txt comes back.
	e.run(exitcode.OK, "backup", "--ignore-file-name", "", e.src)
	out, _ = e.run(exitcode.OK, "ls", "latest", filepath.Join(e.src, "sub"))
	if !strings.Contains(out, "b.txt") {
		t.Errorf("ls sub without ignore file:\n%s", out)
	}
	e.run(exitcode.Usage, "backup", "--exclude", "!neg", e.src)
	bad := filepath.Join(e.dir, "badpats")
	write(t, bad, "[\n")
	e.run(exitcode.Usage, "backup", "--exclude-file", bad, e.src)
}

// T-164 → S-5.1, S-5.2: the CLI uses the client cache (and the previous
// snapshot without it); --no-cache reads everything.
func TestBackupCache(t *testing.T) {
	e := newEnv(t)
	e.run(exitcode.OK, "init")
	old := time.Now().Add(-time.Hour)
	for _, p := range []string{"a.txt", "sub/b.txt"} {
		_ = os.Chtimes(filepath.Join(e.src, p), old, old)
	}
	time.Sleep(1100 * time.Millisecond) // ctime out of the racy window
	e.run(exitcode.OK, "backup", e.src)
	out, _ := e.run(exitcode.OK, "backup", e.src)
	if !strings.Contains(out, "(2 unchanged)") {
		t.Errorf("cache not used:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "xdg-cache", "amrta")); err != nil {
		t.Errorf("cache dir: %v", err)
	}
	out, _ = e.run(exitcode.OK, "backup", "--cache-dir", filepath.Join(e.dir, "other-cache"), e.src)
	if !strings.Contains(out, "(2 unchanged)") { // empty cache: parent snapshot
		t.Errorf("parent not used:\n%s", out)
	}
	out, _ = e.run(exitcode.OK, "backup", "--no-cache", e.src)
	if !strings.Contains(out, "(0 unchanged)") {
		t.Errorf("--no-cache:\n%s", out)
	}
	// Unusable cache dir: warning only.
	blocker := filepath.Join(e.dir, "blocker")
	write(t, blocker, "")
	_, errOut := e.run(exitcode.OK, "backup", "--cache-dir", blocker, e.src)
	if !strings.Contains(errOut, "no cache") {
		t.Errorf("stderr: %s", errOut)
	}
}

// T-172 → S-9.2, S-9.5: restore --include/--exclude, --dry-run, existing
// policies (mutually exclusive).
func TestRestoreFlags(t *testing.T) {
	e := newEnv(t)
	e.run(exitcode.OK, "init")
	e.run(exitcode.OK, "backup", e.src)
	dst := filepath.Join(e.dir, "dst")
	out, _ := e.run(exitcode.OK, "restore", "latest", "-t", dst, "--dry-run", "-i", filepath.Join(e.src, "sub"))
	if !strings.Contains(out, "create    "+filepath.Join(e.src, "sub", "b.txt")) || strings.Contains(out, "a.txt") || !strings.Contains(out, "would restore") {
		t.Errorf("dry run:\n%s", out)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Error("dry run wrote the target")
	}
	out, _ = e.run(exitcode.OK, "--json", "restore", "latest", "-t", dst, "-n")
	if !strings.Contains(out, `"actions"`) {
		t.Errorf("json dry run: %s", out)
	}
	e.run(exitcode.OK, "restore", "latest", "-t", dst, "-e", "*.txt")
	if _, err := os.Stat(filepath.Join(dst, e.src, "a.txt")); !os.IsNotExist(err) {
		t.Error("excluded file restored")
	}
	e.run(exitcode.OK, "restore", "latest", "-t", dst)                 // only dirs existed: entered, files added
	_, errOut := e.run(exitcode.Error, "restore", "latest", "-t", dst) // files exist now: refuse
	if strings.Contains(errOut, dst) || !strings.Contains(errOut, ": exists in target") || strings.Count(errOut, "hint:") != 1 {
		t.Errorf("refuse stderr:\n%s", errOut)
	}
	out, _ = e.run(exitcode.OK, "restore", "latest", "-t", dst, "--skip-existing")
	if !strings.Contains(out, "skipped") {
		t.Errorf("skip: %s", out)
	}
	e.run(exitcode.OK, "restore", "latest", "-t", dst, "--only-changed")
	e.run(exitcode.Usage, "restore", "latest", "-t", dst, "--overwrite", "--skip-existing")
	e.run(exitcode.Usage, "restore", "latest", "-t", dst, "-i", "!x")
	e.run(exitcode.Usage, "restore", "latest", "-t", dst, "-e", "[")
}

// T-177 → S-9.6: CLI find and diff.
func TestFindDiff(t *testing.T) {
	e := newEnv(t)
	e.run(exitcode.OK, "init")
	e.run(exitcode.OK, "backup", e.src)
	write(t, filepath.Join(e.src, "new.txt"), "n")
	e.run(exitcode.OK, "backup", e.src)
	out, _ := e.run(exitcode.OK, "find", "*.txt")
	if strings.Count(out, "a.txt") != 2 || strings.Count(out, "new.txt") != 1 {
		t.Errorf("find:\n%s", out)
	}
	out, _ = e.run(exitcode.OK, "--json", "find", "-s", "latest", "new.txt")
	if !strings.Contains(out, `"path"`) || !strings.Contains(out, "new.txt") {
		t.Errorf("find json: %s", out)
	}
	refs := strings.Fields(e.snapshotIDs())
	out, _ = e.run(exitcode.OK, "diff", refs[0], refs[1])
	if !strings.Contains(out, "+ "+filepath.Join(e.src, "new.txt")) || !strings.Contains(out, "1 added") {
		t.Errorf("diff:\n%s", out)
	}
	out, _ = e.run(exitcode.OK, "--json", "diff", refs[0], "latest")
	if !strings.Contains(out, `"op": "+"`) {
		t.Errorf("diff json: %s", out)
	}
	e.run(exitcode.Usage, "find", "!x")
	e.run(exitcode.Error, "diff", "ffffffff", "latest")
}

// snapshotIDs returns this client's snapshot IDs, oldest first.
func (e *env) snapshotIDs() string {
	out, _ := e.run(exitcode.OK, "--json", "snapshots")
	var list []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for _, s := range list {
		ids = append(ids, s.ID)
	}
	return strings.Join(ids, " ")
}

// T-178 → S-9.1: restore into / asks first: --yes, or "yes" on a terminal;
// without a terminal it is a usage error; a dry run needs no confirmation.
func TestRestoreRootConfirm(t *testing.T) {
	e := newEnv(t)
	e.run(exitcode.OK, "init")
	e.run(exitcode.OK, "backup", e.src)
	_, errOut := e.run(exitcode.Usage, "restore", "latest", "-t", "/")
	if !strings.Contains(errOut, "--yes") {
		t.Errorf("stderr: %s", errOut)
	}
	e.run(exitcode.OK, "restore", "latest", "-t", "/", "-n", "--skip-existing")
	var out, errb bytes.Buffer
	g := &Globals{out: &out, errOut: &errb}
	if err := askYes(g, strings.NewReader("yes\n")); err != nil {
		t.Errorf("yes refused: %v", err)
	}
	if err := askYes(g, strings.NewReader("y\n")); err == nil {
		t.Error("'y' accepted")
	}
	if !strings.Contains(errb.String(), "Type yes") {
		t.Errorf("prompt: %q", errb.String())
	}
	if err := confirmRoot(g, e.dir, false, false); err != nil {
		t.Errorf("non-root target asked: %v", err)
	}
}

// T-164 (M-5): the cache base dir is never backed up, also with --no-cache.
func TestCacheDirNeverBackedUp(t *testing.T) {
	e := newEnv(t)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(e.src, ".cache"))
	e.run(exitcode.OK, "init")
	e.run(exitcode.OK, "backup", e.src) // creates the cache below src
	for _, args := range [][]string{{"backup", e.src}, {"backup", "--no-cache", e.src}} {
		e.run(exitcode.OK, args...)
		out, _ := e.run(exitcode.OK, "find", "-s", "latest", filepath.Join(e.src, ".cache", "amrta"))
		if out != "" {
			t.Errorf("%v: cache dir backed up:\n%s", args, out)
		}
	}
}
