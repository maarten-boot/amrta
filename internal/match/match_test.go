// SPDX-License-Identifier: MIT

package match

import (
	"errors"
	"strings"
	"testing"
)

// T-151 → S-1.2, S-9.2: gitignore-subset semantics (ADR-0007 W-2).
func TestMatch(t *testing.T) {
	type c struct {
		path  string
		dir   bool
		match bool
	}
	cases := []struct {
		pat, base string
		cs        []c
	}{
		{"*.o", "/", []c{{"/a.o", false, true}, {"/x/y/b.o", false, true}, {"/x/a.c", false, false}, {"/x.o", true, true}}},
		{"build/", "/", []c{{"/src/build", true, true}, {"/src/build", false, false}, {"/build", true, true}}},
		{"/home/*/.cache", "/", []c{{"/home/u/.cache", true, true}, {"/home/u/x/.cache", true, false}, {"/x/home/u/.cache", true, false}}},
		{"home/u", "/", []c{{"/home/u", true, true}, {"/x/home/u", true, false}}},
		{"a/**/b", "/", []c{{"/a/b", false, true}, {"/a/x/y/b", false, true}, {"/a/x/c", false, false}}},
		{"**/node_modules", "/", []c{{"/node_modules", true, true}, {"/p/q/node_modules", true, true}}},
		{"/var/log/**", "/", []c{{"/var/log", true, false}, {"/var/log/x", false, true}, {"/var/log/a/b", false, true}}},
		{"tmp", "/home/u", []c{{"/home/u/tmp", true, true}, {"/home/u/a/tmp", true, true}, {"/home/tmp", true, false}, {"/home/u", true, false}}},
		{"/only", "/home/u", []c{{"/home/u/only", false, true}, {"/home/u/a/only", false, false}}},
		{"f?le[0-9]", "/", []c{{"/d/file1", false, true}, {"/d/file", false, false}}},
		{`\#lit`, "/", []c{{"/d/#lit", false, true}}},
		{"**", "/srv", []c{{"/srv/a", false, true}, {"/srv", true, false}, {"/other", false, false}}},
	}
	for _, tc := range cases {
		p, ok, err := Parse(tc.pat, tc.base)
		if err != nil || !ok {
			t.Fatalf("Parse(%q): ok=%v err=%v", tc.pat, ok, err)
		}
		if p.String() != tc.pat {
			t.Errorf("String = %q", p.String())
		}
		for _, x := range tc.cs {
			if got := p.Match(x.path, x.dir); got != x.match {
				t.Errorf("%q base %s: Match(%s, dir=%v) = %v, want %v", tc.pat, tc.base, x.path, x.dir, got, x.match)
			}
		}
	}
}

func TestParseSkipAndErrors(t *testing.T) {
	for _, s := range []string{"", "   ", "# comment"} {
		if _, ok, err := Parse(s, "/"); ok || err != nil {
			t.Errorf("Parse(%q): ok=%v err=%v", s, ok, err)
		}
	}
	for _, s := range []string{"!neg", "/", "a//b", "a/../b", "[", "./x"} {
		if _, _, err := Parse(s, "/"); !errors.Is(err, ErrPattern) {
			t.Errorf("Parse(%q): err=%v, want ErrPattern", s, err)
		}
	}
	if _, _, err := Parse("x", "rel"); !errors.Is(err, ErrPattern) {
		t.Errorf("relative base: %v", err)
	}
}

func TestMayMatchBelow(t *testing.T) {
	cases := []struct {
		pat, base, dir string
		want           bool
	}{
		{"/home/*/docs", "/", "/", true},
		{"/home/*/docs", "/", "/home", true},
		{"/home/*/docs", "/", "/home/u", true},
		{"/home/*/docs", "/", "/home/u/docs", false}, // the dir itself matches; nothing deeper
		{"/home/*/docs", "/", "/etc", false},
		{"/a/**/b", "/", "/a/x/y", true},
		{"*.txt", "/srv", "/", true},
		{"*.txt", "/srv", "/srv/x", true},
		{"*.txt", "/srv", "/etc", false},
	}
	for _, tc := range cases {
		p, _, err := Parse(tc.pat, tc.base)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.MayMatchBelow(tc.dir); got != tc.want {
			t.Errorf("%q base %s: MayMatchBelow(%s) = %v, want %v", tc.pat, tc.base, tc.dir, got, tc.want)
		}
	}
}

func TestSetAndReadFrom(t *testing.T) {
	s, err := ReadFrom(strings.NewReader("# ignore\n*.log\n\n/cache/\n"), "/p", "ign")
	if err != nil || len(s) != 2 {
		t.Fatalf("ReadFrom: %v %v", s, err)
	}
	if !s.Match("/p/x/a.log", false) || !s.Match("/p/cache", true) || s.Match("/p/cache", false) || s.Match("/q/a.log", false) {
		t.Error("Set.Match wrong")
	}
	if !s.MayMatchBelow("/") || s.MayMatchBelow("/q") {
		t.Error("Set.MayMatchBelow wrong")
	}
	if _, err := ReadFrom(strings.NewReader("ok\n!bad\n"), "/", "ign"); err == nil || !strings.Contains(err.Error(), "ign:2") {
		t.Errorf("line number missing: %v", err)
	}
	all, err := ParseAll([]string{"a", "", "b/"}, "/")
	if err != nil || len(all) != 2 {
		t.Errorf("ParseAll: %v %v", all, err)
	}
	if _, err := ParseAll([]string{"!x"}, "/"); err == nil {
		t.Error("ParseAll accepted negation")
	}
}

func FuzzParseMatch(f *testing.F) {
	f.Add("a/**/b*", "/a/x/b1")
	f.Add("*.o", "/x.o")
	f.Fuzz(func(_ *testing.T, pat, p string) {
		pt, ok, err := Parse(pat, "/")
		if err != nil || !ok || !strings.HasPrefix(p, "/") {
			return
		}
		_ = pt.Match(p, true)
		_ = pt.MayMatchBelow(p)
	})
}
