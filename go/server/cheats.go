// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	lantern "github.com/JigSawFr/lantern-sdk/go"
)

// Cheat sets (SPEC.md § 10).

// cheatBody is a cheat set's document: its text (1 MiB at most), escaped in JSON.
const cheatBody = 3 << 20

// cheatLine is a line of a cheat set in Atmosphère's or Luma3DS's format: a [name], a {master}, or hex
// words (Annex A).
var cheatLine = regexp.MustCompile(`^\s*(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)?\s*$`)

// cheatSourceOK is a source (SPEC.md § 10): a name of 1 to 64 letters, digits, spaces and . ' ( ) -, a letter
// or a digit first, no space last.
func cheatSourceOK(source string) bool {
	runes := []rune(source)
	if len(runes) == 0 || len(runes) > 64 || !utf8.ValidString(source) {
		return false
	}
	for i, c := range runes {
		alnum := unicode.IsLetter(c) || unicode.IsDigit(c) || unicode.IsMark(c)
		if i == 0 && !alnum {
			return false
		}
		if !alnum && !strings.ContainsRune(" .'()-", c) {
			return false
		}
	}
	return runes[len(runes)-1] != ' '
}

func cheatKey(c lantern.CheatSet) [4]string {
	return [4]string{c.Platform, c.TitleID, deref(c.BuildID), deref(c.Source)}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// handleCheats is GET <base>/v1/cheats (SPEC.md § 10).
func (s *Server) handleCheats(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	titleID, buildID := q["title_id"], q["build_id"]
	if titleID != "" && !lantern.CoreIDPattern.MatchString(titleID) {
		return badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
	}
	if buildID != "" && !lantern.BuildIDPattern.MatchString(buildID) {
		return badRequest("build_id is 1 to 64 letters, digits, '.', '_' and '-'.")
	}
	all, err := s.cheatSource().Cheats(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	sets := []lantern.CheatSet{}
	for _, c := range all {
		if !hide(c.Platform, c.TitleID) && (platform == "" || c.Platform == platform) &&
			(titleID == "" || c.TitleID == titleID) && (buildID == "" || deref(c.BuildID) == buildID) {
			sets = append(sets, c)
		}
	}
	slices.SortFunc(sets, func(a, b lantern.CheatSet) int {
		ka, kb := cheatKey(a), cheatKey(b)
		ka[3], kb[3] = strings.ToLower(ka[3]), strings.ToLower(kb[3])
		for i := range ka {
			if c := strings.Compare(ka[i], kb[i]); c != 0 {
				return c
			}
		}
		return strings.Compare(a.ID, b.ID)
	})
	s.writeJSON(w, r, http.StatusOK, lantern.CheatSets{Schema: lantern.Schema, Cheats: sets})
	return nil
}

// findCheat is the set of this id the caller may see, on the platform named when one is.
func (s *Server) findCheat(r *http.Request, id string) (*lantern.CheatSet, *Problem) {
	q, p := query(r)
	if p != nil {
		return nil, p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return nil, p
	}
	all, err := s.cheatSource().Cheats(r.Context())
	if err != nil {
		return nil, s.fail(r, err)
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return nil, s.fail(r, err)
	}
	for _, c := range all {
		if c.ID == id && (platform == "" || c.Platform == platform) && !hide(c.Platform, c.TitleID) {
			return &c, nil
		}
	}
	return nil, NotFound("No such cheat set.")
}

// handleCheatText is GET <base>/v1/cheats/{id}: the set's text, as a file (SPEC.md § 6.6, § 10).
func (s *Server) handleCheatText(w http.ResponseWriter, r *http.Request) *Problem {
	id, _ := r.Context().Value(argKey{}).(string)
	if _, p := s.findCheat(r, id); p != nil {
		return p
	}
	file, err := s.cheatSource().CheatFile(r.Context(), id)
	if err != nil {
		return s.fail(r, err)
	}
	return s.serveFile(w, r, file)
}

// cheatInput reads and checks a cheat set to write (SPEC.md § 10, § 13, Annex A): its platform, title and build
// in the profile's forms, its source and note, its text within 1 MiB and in the platform's format.
func cheatInput(r *http.Request) (*CheatInput, *Problem) {
	caps := map[string]int{"text": cheatBody}
	for k, v := range lantern.StringCaps {
		caps[k] = v
	}
	raw, p := documentOf(r, cheatBody, caps)
	if p != nil {
		return nil, p
	}
	canonical, err := lantern.Canonical(raw)
	var doc lantern.CheatWrite
	if err != nil || doc.UnmarshalJSON(canonical) != nil {
		return nil, badRequest("A cheat set is {schema, platform, title_id, build_id, text, …}.")
	}
	if !lantern.IsPlatform(doc.Platform) || doc.Platform == "web" {
		return nil, badRequest("platform is a platform's name (SPEC.md § 4.3).")
	}
	prof := lantern.ProfileOf(doc.Platform)
	if prof != nil && prof.Cheats == nil {
		return nil, badRequest(doc.Platform + " has no cheats (Annex A).")
	}
	if !lantern.CoreIDPattern.MatchString(doc.TitleID) || (prof != nil && prof.TitleID != nil && !prof.TitleID.MatchString(doc.TitleID)) {
		return nil, badRequest("title_id is not a title id of " + doc.Platform + ".")
	}
	in := &CheatInput{Platform: doc.Platform, TitleID: doc.TitleID, BuildID: deref(doc.BuildID), Note: deref(doc.Note), Text: doc.Text}
	if prof != nil && prof.Cheats.BuildID != nil && (doc.BuildID == nil || !prof.Cheats.BuildID.MatchString(*doc.BuildID)) {
		return nil, badRequest("build_id is the game's build, in " + doc.Platform + "'s form (Annex A).")
	}
	if doc.BuildID != nil && !lantern.BuildIDPattern.MatchString(*doc.BuildID) {
		return nil, badRequest("build_id is 1 to 64 letters, digits, '.', '_' and '-'.")
	}
	in.Source = "Lantern"
	if doc.Source != nil {
		in.Source = *doc.Source
	}
	if !cheatSourceOK(in.Source) {
		return nil, badRequest("source is 1 to 64 letters, digits, spaces and . ' ( ) -, a letter or a digit first.")
	}
	if doc.Note != nil && (lantern.Printable(*doc.Note, lantern.MaxNote) != *doc.Note || strings.Contains(*doc.Note, "\n")) {
		return nil, badRequest("note: 120 bytes at most, without control characters.")
	}
	if len(doc.Text) > lantern.MaxCheatSet {
		return nil, NewProblem(413, "too_large", "A cheat set is 1048576 bytes at most (SPEC.md § 13).")
	}
	for _, c := range doc.Text {
		if (c < 32 && c != '\t' && c != '\r' && c != '\n') || c == 127 {
			return nil, badRequest("text has a control character.")
		}
	}
	format := ""
	if prof != nil {
		format = prof.Cheats.Format
	}
	switch format {
	case "atmosphere", "gateshark":
		for n, line := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(doc.Text, "\r\n", "\n"), "\n"), "\n") {
			if !cheatLine.MatchString(line) {
				return nil, badRequest("line " + strconv.Itoa(n+1) + " is neither a [name] nor words of 8 hex digits (" + format + ", Annex A).")
			}
		}
	case "json":
		if !json.Valid([]byte(doc.Text)) {
			return nil, badRequest("text is a set in JSON (Annex A).")
		}
	}
	return in, nil
}

// handleCheatPost is POST <base>/v1/cheats (SPEC.md § 10, scope cheats.write).
func (s *Server) handleCheatPost(w http.ResponseWriter, r *http.Request) *Problem {
	in, p := cheatInput(r)
	if p != nil {
		return p
	}
	hide, err := s.hider(r, callerOf(r))
	if err != nil {
		return s.fail(r, err)
	}
	if hide(in.Platform, in.TitleID) {
		return NotFound("No such title on this server.")
	}
	s.cheatsMu.Lock()
	defer s.cheatsMu.Unlock()
	all, err := s.cheatSource().Cheats(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	key := [4]string{in.Platform, in.TitleID, in.BuildID, in.Source}
	for _, c := range all {
		if cheatKey(c) == key {
			return NewProblem(409, "conflict", "This set exists, "+c.ID+": PUT replaces it (SPEC.md § 10).")
		}
	}
	made, err := s.cheatWriter().WriteCheat(r.Context(), *in)
	if err != nil {
		return s.fail(r, err)
	}
	schema := int64(lantern.Schema)
	made.Schema = &schema
	s.writeJSON(w, r, http.StatusCreated, made)
	return nil
}

// handleCheatWrite is PUT and DELETE <base>/v1/cheats/{id} (SPEC.md § 10, scope cheats.write).
func (s *Server) handleCheatWrite(w http.ResponseWriter, r *http.Request) *Problem {
	id, _ := r.Context().Value(argKey{}).(string)
	s.cheatsMu.Lock()
	defer s.cheatsMu.Unlock()
	found, p := s.findCheat(r, id)
	if p != nil {
		return p
	}
	if r.Method == http.MethodDelete {
		if _, err := s.cheatWriter().DeleteCheat(r.Context(), found.ID); err != nil {
			return s.fail(r, err)
		}
		return noContent(w, r)
	}
	in, p := cheatInput(r)
	if p != nil {
		return p
	}
	if [4]string{in.Platform, in.TitleID, in.BuildID, in.Source} != cheatKey(*found) {
		return badRequest("PUT replaces a set's text and note; its platform, title, build and source stay.")
	}
	in.Replacing = found.ID
	if _, err := s.cheatWriter().WriteCheat(r.Context(), *in); err != nil {
		return s.fail(r, err)
	}
	return noContent(w, r)
}

// noContent answers 204.
func noContent(w http.ResponseWriter, r *http.Request) *Problem {
	setCaching(w.Header(), r)
	w.WriteHeader(http.StatusNoContent)
	return nil
}
