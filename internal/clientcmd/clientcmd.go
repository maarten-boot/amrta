// SPDX-License-Identifier: MIT

// Package clientcmd is the amrta client command line (S-11.1, S-11.4), built
// with kong (O-7). M2: commands work on a local repository directory; M4 adds
// the server transport behind the same commands.
package clientcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alecthomas/kong"
	"golang.org/x/term"

	"github.com/maarten-boot/amrta/internal/crypt"
	"github.com/maarten-boot/amrta/internal/exitcode"
	"github.com/maarten-boot/amrta/internal/repo"
	"github.com/maarten-boot/amrta/internal/version"
)

// Globals are flags shared by all commands.
type Globals struct {
	Repo         string           `short:"r" env:"AMRTA_REPO" help:"Repository directory."`
	KeyFile      string           `env:"AMRTA_KEY_FILE" help:"Key file (default: ~/.config/amrta/key)."`
	PasswordFile string           `env:"AMRTA_PASSWORD_FILE" help:"File whose first line is the passphrase (default: prompt)."`
	JSON         bool             `help:"Machine-readable JSON output."`
	Version      kong.VersionFlag `help:"Print version and exit."`

	stdin       io.Reader
	out, errOut io.Writer
}

// CLI is the command tree.
type CLI struct {
	Globals

	Init      InitCmd      `cmd:"" help:"Create a repository (and a key if none exists)."`
	Key       KeyCmd       `cmd:"" help:"Manage the client key."`
	Backup    BackupCmd    `cmd:"" help:"Back up paths into a new snapshot."`
	Snapshots SnapshotsCmd `cmd:"" help:"List this client's snapshots."`
	Ls        LsCmd        `cmd:"" help:"List the entries of a snapshot."`
	Find      FindCmd      `cmd:"" help:"Find entries in snapshots by pattern."`
	Diff      DiffCmd      `cmd:"" help:"Show differences between two snapshots."`
	Restore   RestoreCmd   `cmd:"" help:"Restore a snapshot to a directory."`
	Check     CheckCmd     `cmd:"" help:"Check repository consistency (and, with --read-data, every block)."`
}

// exitError carries an exit code (S-11.4) with an optional message.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

func partial(err error) error { return &exitError{code: exitcode.Partial, err: err} }

func usage(format string, args ...any) error {
	return &exitError{code: exitcode.Usage, err: fmt.Errorf(format, args...)}
}

type exitPanic int

// Run executes the client CLI and returns the exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	var cli CLI
	cli.stdin, cli.out, cli.errOut = stdin, stdout, stderr
	parser, err := kong.New(&cli,
		kong.Name("amrta"),
		kong.Description("amrta: deduplicating, encrypted backup."),
		kong.Writers(stdout, stderr),
		kong.Exit(func(c int) { panic(exitPanic(c)) }),
		kong.Vars{"version": version.String("amrta"), "snapshot_help": snapshotHelp},
		kong.UsageOnError(),
	)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "amrta:", err)
		return exitcode.Error
	}
	defer func() {
		if r := recover(); r != nil {
			c, ok := r.(exitPanic)
			if !ok {
				panic(r)
			}
			code = int(c)
			if code != exitcode.OK {
				code = exitcode.Usage
			}
		}
	}()
	ctx, err := parser.Parse(args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "amrta:", err)
		return exitcode.Usage
	}
	if err := ctx.Run(&cli.Globals); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if ee.err != nil {
				_, _ = fmt.Fprintln(stderr, "amrta:", ee.err)
			}
			return ee.code
		}
		_, _ = fmt.Fprintln(stderr, "amrta:", err)
		return exitcode.Error
	}
	return exitcode.OK
}

func (g *Globals) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(g.out, format, args...)
}

func (g *Globals) warnf(format string, args ...any) {
	_, _ = fmt.Fprintf(g.errOut, format, args...)
}

func (g *Globals) printJSON(v any) error {
	enc := json.NewEncoder(g.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (g *Globals) keyPath() (string, error) {
	if g.KeyFile != "" {
		return g.KeyFile, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", usage("no --key-file and no config dir: %v", err)
	}
	return filepath.Join(dir, "amrta", "key"), nil
}

func (g *Globals) repoDir() (string, error) {
	if g.Repo == "" {
		return "", usage("no repository: use --repo or AMRTA_REPO")
	}
	return g.Repo, nil
}

func (g *Globals) openRepo(readOnly bool) (*repo.Repo, error) {
	dir, err := g.repoDir()
	if err != nil {
		return nil, err
	}
	r, err := repo.Open(dir, repo.Options{ReadOnly: readOnly})
	if err != nil {
		return nil, err
	}
	for _, w := range r.Warnings {
		g.warnf("warning: %s\n", w)
	}
	return r, nil
}

// passphrase reads the passphrase from --password-file or the terminal.
func (g *Globals) passphrase(prompt string) ([]byte, error) {
	if g.PasswordFile != "" {
		return readSecretFile(g.PasswordFile)
	}
	return promptSecret(g, prompt)
}

func readSecretFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path given by the user
	if err != nil {
		return nil, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return nil, fmt.Errorf("%s: empty passphrase", path)
	}
	return []byte(line), nil
}

func promptSecret(g *Globals, prompt string) ([]byte, error) {
	f, ok := g.stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) { //nolint:gosec // fd fits int
		return nil, usage("no passphrase: use --password-file or AMRTA_PASSWORD_FILE (stdin is not a terminal)")
	}
	g.warnf("%s: ", prompt)
	b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // fd fits int
	g.warnf("\n")
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("empty passphrase")
	}
	return b, nil
}

// newPassphrase asks twice on a terminal; a password file is taken as is.
func (g *Globals) newPassphrase() ([]byte, error) {
	p, err := g.passphrase("New passphrase")
	if err != nil || g.PasswordFile != "" {
		return p, err
	}
	again, err := promptSecret(g, "Repeat passphrase")
	if err != nil {
		return nil, err
	}
	if string(again) != string(p) {
		return nil, errors.New("passphrases differ")
	}
	return p, nil
}

// keys unlocks the key file.
func (g *Globals) keys() (*crypt.Keys, error) {
	path, err := g.keyPath()
	if err != nil {
		return nil, err
	}
	kf, err := loadKeyFile(path)
	if err != nil {
		return nil, err
	}
	pass, err := g.passphrase("Passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	mk, err := kf.Unlock(pass)
	if err != nil {
		return nil, fmt.Errorf("unlock %s: %w (wrong passphrase?)", path, err)
	}
	defer mk.Wipe()
	return crypt.Derive(mk), nil
}

func loadKeyFile(path string) (*crypt.KeyFile, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path given by the user
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no key file %s: run 'amrta key init' or 'amrta init'", path)
		}
		return nil, err
	}
	return crypt.UnmarshalKeyFile(b)
}

// saveKeyFile writes kf atomically with mode 0600 (directory 0700).
func saveKeyFile(path string, kf *crypt.KeyFile, replace bool) error {
	b, err := kf.Marshal()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if !replace {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("key file %s already exists", path)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}
