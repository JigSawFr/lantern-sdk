// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a Library may offer beyond the apps and their files (SPEC.md § 4.2): each interface is a family
// of routes, offered when the library implements it. A library that also implements FamilySource offers
// only the families it lists, so that a library that has none of a family yet can say so.

// FamilySource narrows the families a library offers (`titles`, `changes`, `sections`, `homebrew`,
// `cheats`) to those it lists; without it, a library offers every family whose interface it implements.
type FamilySource interface {
	Families() []string
}

// TitleSource is the family `titles` (SPEC.md § 7): what the library knows about its games.
type TitleSource interface {
	// Titles are every title, each with its texts in the best of languages it has (Accept-Language,
	// best first; empty for none asked).
	Titles(ctx context.Context, languages []string) ([]lantern.Title, error)
}

// HomebrewSource is the family `homebrew` (SPEC.md § 8).
type HomebrewSource interface {
	// Homebrew are every entry, with its manifests (a listing leaves them out by itself).
	Homebrew(ctx context.Context, languages []string) ([]lantern.Homebrew, error)
}

// CheatSource is the family `cheats` (SPEC.md § 10): the sets, and the text of each.
type CheatSource interface {
	Cheats(ctx context.Context) ([]lantern.CheatSet, error)
	// CheatFile is the text of a set, a *Problem 404 (NotFound) for an id it does not know.
	CheatFile(ctx context.Context, id string) (File, error)
}

// CheatWriter is a library whose cheat sets clients may write, with the scope `cheats.write` (SPEC.md § 10),
// when Options.CheatWrites is set. The server checks what is written (the platform's format, the limits,
// a set that exists) before it calls these.
type CheatWriter interface {
	// WriteCheat is a new set, or, with Replacing, the set of that id with this text and note under the
	// same id.
	WriteCheat(ctx context.Context, w CheatInput) (lantern.CheatSet, error)
	// DeleteCheat removes a set; false when there is none of that id.
	DeleteCheat(ctx context.Context, id string) (bool, error)
}

// CheatInput is a cheat set to write, as the server checked it.
type CheatInput struct {
	Platform, TitleID, Source, Text string
	BuildID, Note                   string // empty for none
	Replacing                       string // the id of the set a PUT replaces
}

// SectionSource is the family `sections` (SPEC.md § 6.5): the shelves the library curates.
type SectionSource interface {
	// Sections are every shelf, its title in the best of languages it has. The server leaves out the apps a
	// caller does not see (another platform, a rating cap) and the shelves left empty.
	Sections(ctx context.Context, languages []string) ([]lantern.Section, error)
}

// MediaSource serves the images of titles on the library's own origin (SPEC.md § 7.1, L-7.1-2): give an image's
// `url` as <base>/v1/media/<sha256>.<ext> (its `sha256` set), and the server serves that name for a year, immutable,
// to whoever may see a title that shows it.
type MediaSource interface {
	// Media is the image named <sha256>.<ext>, a *Problem 404 (NotFound) for another.
	Media(ctx context.Context, name string) (File, error)
}

// Journaled is a library that keeps a change journal, for the family `changes` (SPEC.md § 6.4) and for
// /v1/titles/changes (§ 7.3). Without it, /v1/changes is not offered and /v1/titles/changes answers 410 to any
// token.
type Journaled interface {
	// Journal is the journal, or nil for none.
	Journal() Journal
}

// Journal is a library's change journal. Positions grow with each change; Epoch changes when the journal
// starts over (a token of another epoch is too old).
type Journal interface {
	Epoch() string
	Position() int64
	// Oldest is the oldest position the journal still answers from.
	Oldest() int64
	// AppChanges are the apps added since position after and still there, and the ids of those removed.
	AppChanges(ctx context.Context, after int64, platform string) (added []lantern.App, removed []string, err error)
	// TitleChanges are the titles added or changed since after and still there, and those removed.
	TitleChanges(ctx context.Context, after int64, platform string, languages []string) (titles []lantern.Title, removed []lantern.RemovedTitle, err error)
}

// listed reports whether the library offers the family: it implements the interface and, when it names its
// families, lists it.
func (s *Server) listed(family string) bool {
	if f, ok := s.lib.(FamilySource); ok {
		return slices.Contains(f.Families(), family)
	}
	return true
}

func (s *Server) titleSource() TitleSource {
	if t, ok := s.lib.(TitleSource); ok && s.listed("titles") {
		return t
	}
	return nil
}

func (s *Server) homebrewSource() HomebrewSource {
	if h, ok := s.lib.(HomebrewSource); ok && s.listed("homebrew") {
		return h
	}
	return nil
}

func (s *Server) cheatSource() CheatSource {
	if c, ok := s.lib.(CheatSource); ok && s.listed("cheats") {
		return c
	}
	return nil
}

func (s *Server) cheatWriter() CheatWriter {
	if c, ok := s.lib.(CheatWriter); ok && s.cheatWrites && s.cheatSource() != nil {
		return c
	}
	return nil
}

func (s *Server) sectionSource() SectionSource {
	if c, ok := s.lib.(SectionSource); ok && s.listed("sections") {
		return c
	}
	return nil
}

func (s *Server) journal() Journal {
	if j, ok := s.lib.(Journaled); ok && s.listed("changes") {
		return j.Journal()
	}
	return nil
}

// languagesOf are the languages Accept-Language asks for, best first (SPEC.md § 2.2): their tags as written,
// in lower case, without the wildcard.
func languagesOf(r *http.Request) []string {
	type weighted struct {
		tag string
		q   float64
		n   int
	}
	var found []weighted
	for n, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || tag == "*" {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil {
					f = 0
				}
				q = f
			}
		}
		if q > 0 {
			found = append(found, weighted{tag, q, n})
		}
	}
	slices.SortStableFunc(found, func(a, b weighted) int {
		switch {
		case a.q > b.q:
			return -1
		case a.q < b.q:
			return 1
		}
		return a.n - b.n
	})
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = f.tag
	}
	return out
}

// hider is whether the caller's rating cap hides a title (platform, title id), its apps and its cheat sets
// (SPEC.md § 5.6). A title the library does not describe is unrated.
func (s *Server) hider(r *http.Request, c *caller) (func(platform, titleID string) bool, error) {
	if c.cap == nil {
		return func(string, string) bool { return false }, nil
	}
	type key struct{ platform, titleID string }
	rated := map[key][]lantern.Rating{}
	if source := s.titleSource(); source != nil {
		titles, err := source.Titles(r.Context(), nil)
		if err != nil {
			return nil, err
		}
		for _, t := range titles {
			rated[key{t.Platform, t.TitleID}] = t.Ratings
		}
	}
	cap := c.cap
	return func(platform, titleID string) bool {
		return lantern.HiddenByCap(rated[key{platform, titleID}], cap)
	}, nil
}

// fileHidden is whether the file is a hidden app's or a hidden homebrew's (SPEC.md § 5.6).
func (s *Server) fileHidden(r *http.Request, c *caller, id string) (bool, error) {
	if c.cap == nil {
		return false, nil
	}
	hide, err := s.hider(r, c)
	if err != nil {
		return false, err
	}
	apps, err := s.apps(r)
	if err != nil {
		return false, err
	}
	tail := "/files/" + id
	for _, a := range apps {
		if strings.HasSuffix(a.File, tail) && hide(a.Platform, a.TitleID) {
			return true, nil
		}
	}
	if source := s.homebrewSource(); source != nil {
		entries, err := source.Homebrew(r.Context(), nil)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if !lantern.HiddenByCap(e.Ratings, c.cap) {
				continue
			}
			for _, p := range append([]lantern.Package{e.Package}, e.Packages...) {
				if strings.HasSuffix(p.File, tail) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}
