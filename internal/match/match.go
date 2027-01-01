// SPDX-License-Identifier: MIT

// Package match implements the path patterns used by backup excludes,
// .amrtaignore files, partial restore and find (ADR-0007 W-2): a subset of
// gitignore, matched against absolute, clean paths.
//
//   - A pattern with a '/' at the start or in the middle is anchored to its
//     base dir ("/" for command-line patterns, the ignore file's dir for
//     .amrtaignore); otherwise it matches the last path component at any
//     depth below the base.
//   - A trailing '/' matches directories only.
//   - '*', '?' and '[...]' match within one component (path.Match), '**'
//     matches any number of components; a trailing "/**" matches everything
//     inside a dir but not the dir itself.
//   - '#' starts a comment line; no negation ('!') in v1.
package match

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// ErrPattern marks an invalid pattern.
var ErrPattern = errors.New("match: bad pattern")

// Pattern is one compiled pattern.
type Pattern struct {
	src      string
	base     string   // absolute, clean
	comps    []string // anchored: components relative to base; else one basename pattern
	anchored bool
	dirOnly  bool
}

func (p Pattern) String() string { return p.src }

// Parse compiles pattern s relative to base (an absolute dir). It returns
// ok=false for blank lines and comments.
func Parse(s, base string) (p Pattern, ok bool, err error) {
	src := s
	s = strings.TrimRight(s, " \t\r")
	if s == "" || strings.HasPrefix(s, "#") {
		return Pattern{}, false, nil
	}
	if strings.HasPrefix(s, "!") {
		return Pattern{}, false, fmt.Errorf("%w: %q: negation not supported", ErrPattern, src)
	}
	if !path.IsAbs(base) {
		return Pattern{}, false, fmt.Errorf("%w: base %q not absolute", ErrPattern, base)
	}
	p = Pattern{src: src, base: path.Clean(base)}
	if strings.HasSuffix(s, "/") {
		p.dirOnly = true
		s = strings.TrimRight(s, "/")
	}
	if s == "" {
		return Pattern{}, false, fmt.Errorf("%w: %q matches nothing", ErrPattern, src)
	}
	p.anchored = strings.Contains(s, "/")
	s = strings.TrimLeft(s, "/")
	for c := range strings.SplitSeq(s, "/") {
		if c == "" || c == "." || c == ".." {
			return Pattern{}, false, fmt.Errorf("%w: %q: empty, '.' or '..' component", ErrPattern, src)
		}
		if _, err := path.Match(c, ""); err != nil {
			return Pattern{}, false, fmt.Errorf("%w: %q: %w", ErrPattern, src, err)
		}
		p.comps = append(p.comps, c)
	}
	if !p.anchored && p.comps[0] == "**" {
		p.anchored = true // "**" alone: everything below base
	}
	return p, true, nil
}

// rel returns the components of abs below base, and whether abs is below
// base (abs == base gives ok with no components).
func rel(base, abs string) ([]string, bool) {
	if abs == base {
		return nil, true
	}
	prefix := base
	if prefix != "/" {
		prefix += "/"
	}
	r, ok := strings.CutPrefix(abs, prefix)
	if !ok || r == "" {
		return nil, false
	}
	return strings.Split(r, "/"), true
}

// Match reports whether abs (absolute, clean) matches p. isDir tells
// whether abs is a directory.
func (p Pattern) Match(abs string, isDir bool) bool {
	if p.dirOnly && !isDir {
		return false
	}
	names, ok := rel(p.base, abs)
	if !ok || len(names) == 0 {
		return false
	}
	if !p.anchored {
		m, _ := path.Match(p.comps[0], names[len(names)-1])
		return m
	}
	return matchComps(p.comps, names)
}

func matchComps(pat, names []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return len(names) > 0 // trailing "**": inside, not the dir itself
			}
			for i := 0; i <= len(names); i++ {
				if matchComps(pat[1:], names[i:]) {
					return true
				}
			}
			return false
		}
		if len(names) == 0 {
			return false
		}
		if m, _ := path.Match(pat[0], names[0]); !m {
			return false
		}
		pat, names = pat[1:], names[1:]
	}
	return len(names) == 0
}

// MayMatchBelow reports whether some path strictly below dir could match p.
// Partial restore and find use it to prune the walk.
func (p Pattern) MayMatchBelow(dir string) bool {
	if _, ok := rel(dir, p.base); ok && dir != p.base {
		return true // base lies below dir
	}
	names, ok := rel(p.base, dir)
	if !ok {
		return false
	}
	if !p.anchored {
		return true
	}
	return prefixMatch(p.comps, names)
}

// prefixMatch reports whether names could be extended to match pat.
func prefixMatch(pat, names []string) bool {
	for len(names) > 0 {
		if len(pat) == 0 {
			return false
		}
		if pat[0] == "**" {
			return true
		}
		if m, _ := path.Match(pat[0], names[0]); !m {
			return false
		}
		pat, names = pat[1:], names[1:]
	}
	return len(pat) > 0
}

// Set is an ordered list of patterns; a path matches when any pattern does.
type Set []Pattern

// Match reports whether any pattern matches abs.
func (s Set) Match(abs string, isDir bool) bool {
	for _, p := range s {
		if p.Match(abs, isDir) {
			return true
		}
	}
	return false
}

// MayMatchBelow reports whether any pattern could match below dir.
func (s Set) MayMatchBelow(dir string) bool {
	for _, p := range s {
		if p.MayMatchBelow(dir) {
			return true
		}
	}
	return false
}

// ParseAll compiles each of pats relative to base.
func ParseAll(pats []string, base string) (Set, error) {
	var s Set
	for _, l := range pats {
		p, ok, err := Parse(l, base)
		if err != nil {
			return nil, err
		}
		if ok {
			s = append(s, p)
		}
	}
	return s, nil
}

// ReadFrom compiles one pattern per line of r relative to base; name is
// used in error messages.
func ReadFrom(r io.Reader, base, name string) (Set, error) {
	var s Set
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		p, ok, err := Parse(sc.Text(), base)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, n, err)
		}
		if ok {
			s = append(s, p)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return s, nil
}
