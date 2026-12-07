// SPDX-License-Identifier: MIT

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/schema"
)

// What a MemoryLibrary holds beyond its apps: titles, homebrew, cheat sets, sections, images, and the journal of
// their changes. Each family is offered once something of it is added (or, for `changes`, WithJournal given).

// MemoryOption tunes a MemoryLibrary.
type MemoryOption func(*MemoryLibrary)

// WithJournal keeps a journal of the library's changes, of the last keep ones (default 10000 when keep is 0),
// which gives the family `changes` (SPEC.md § 6.4) and /v1/titles/changes (§ 7.3).
func WithJournal(keep int) MemoryOption {
	return func(m *MemoryLibrary) {
		if keep <= 0 {
			keep = 10000
		}
		m.journal = &memoryJournal{epoch: randomID("", 4), keep: keep}
		m.families["changes"] = true
	}
}

type journalEvent struct {
	position      int64
	kind, key, pf string
}

// memoryJournal is a journal kept in memory.
type memoryJournal struct {
	epoch  string
	keep   int
	events []journalEvent
	seq    int64
	floor  int64
}

func (j *memoryJournal) record(kind, key, platform string) {
	j.seq++
	j.events = append(j.events, journalEvent{j.seq, kind, key, platform})
	if len(j.events) > j.keep {
		dropped := j.events[:len(j.events)-j.keep]
		j.floor = dropped[len(dropped)-1].position
		j.events = slices.Clone(j.events[len(dropped):])
	}
}

func (j *memoryJournal) since(after int64, kinds []string, platform string) []journalEvent {
	var out []journalEvent
	for _, e := range j.events {
		if e.position > after && slices.Contains(kinds, e.kind) && (platform == "" || e.pf == platform) {
			out = append(out, e)
		}
	}
	return out
}

// Journal implements Journaled.
func (m *MemoryLibrary) Journal() Journal {
	if m.journal == nil {
		return nil
	}
	return memoryJournalView{m}
}

type memoryJournalView struct{ m *MemoryLibrary }

func (v memoryJournalView) Epoch() string { return v.m.journal.epoch }

func (v memoryJournalView) Position() int64 {
	v.m.mu.RLock()
	defer v.m.mu.RUnlock()
	return v.m.journal.seq
}

func (v memoryJournalView) Oldest() int64 {
	v.m.mu.RLock()
	defer v.m.mu.RUnlock()
	return v.m.journal.floor
}

func (v memoryJournalView) AppChanges(_ context.Context, after int64, platform string) ([]lantern.App, []string, error) {
	m := v.m
	m.mu.RLock()
	defer m.mu.RUnlock()
	byID := map[string]lantern.App{}
	for _, a := range m.apps {
		byID[a.ID] = a
	}
	var added []lantern.App
	var removed []string
	seen := map[string]bool{}
	for _, e := range m.journal.since(after, []string{"added", "removed"}, platform) {
		a, there := byID[e.key]
		switch {
		case e.kind == "added" && there && !seen[e.key]:
			seen[e.key] = true
			added = append(added, a)
		case e.kind == "removed" && !there && !slices.Contains(removed, e.key):
			removed = append(removed, e.key)
		}
	}
	slices.Sort(removed)
	return added, removed, nil
}

func (v memoryJournalView) TitleChanges(_ context.Context, after int64, platform string, _ []string) ([]lantern.Title, []lantern.RemovedTitle, error) {
	m := v.m
	m.mu.RLock()
	defer m.mu.RUnlock()
	var keys []string
	for _, e := range m.journal.since(after, []string{"title"}, platform) {
		if !slices.Contains(keys, e.key) {
			keys = append(keys, e.key)
		}
	}
	slices.Sort(keys)
	var changed []lantern.Title
	var removed []lantern.RemovedTitle
	for _, key := range keys {
		p, id, _ := strings.Cut(key, "/")
		if t, ok := m.titles[[2]string{p, id}]; ok {
			changed = append(changed, t)
		} else {
			removed = append(removed, lantern.RemovedTitle{Platform: p, TitleID: id})
		}
	}
	return changed, removed, nil
}

// record writes a change in the journal, if there is one, and tells the server of it (the events of SPEC.md § 18.2).
// The library's lock is held.
func (m *MemoryLibrary) record(kind, key, platform string) {
	if m.journal != nil {
		m.journal.record(kind, key, platform)
	}
	change := LibraryChange{Family: "apps", Platform: platform}
	if kind == "title" {
		change.Family, change.TitleID = "titles", key[len(platform)+1:]
	} else if i := slices.IndexFunc(m.apps, func(a lantern.App) bool { return a.ID == key }); i >= 0 {
		change.TitleID = m.apps[i].TitleID
	} else {
		change.TitleID = m.removedTitle[key]
		delete(m.removedTitle, key)
	}
	m.announce(change)
}

// announce tells the library's listeners of a change. The library's lock is held: a listener must not call back
// into the library.
func (m *MemoryLibrary) announce(changes ...LibraryChange) {
	var position int64
	if m.journal != nil {
		position = m.journal.seq
	}
	for _, listen := range m.listeners {
		listen(position, changes)
	}
}

// OnChange implements ChangeSource: listen is called, with the journal's position after the change, at each
// change of the library, while the library's lock is held.
func (m *MemoryLibrary) OnChange(listen func(position int64, changes []LibraryChange)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listeners = append(m.listeners, listen)
}

// Families implements FamilySource: the families something was added of.
func (m *MemoryLibrary) Families() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.families))
	for f := range m.families {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// checkDefinition is every way a model breaks common.json's definition name.
func checkDefinition(name string, model json.Marshaler) error {
	raw, err := model.MarshalJSON()
	if err != nil {
		return err
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: name})
	if err != nil {
		return err
	}
	problems, err := schema.Definition(name, value)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("lantern: %s: %s", name, strings.Join(problems[:min(3, len(problems))], "; "))
	}
	return nil
}

// served checks that a platform is one a server serves (SPEC.md Annex A.7).
func served(platform, what string) error {
	if !lantern.IsPlatform(platform) || platform == "web" {
		return fmt.Errorf("lantern: %q is not a platform a server serves, for %s (SPEC.md Annex A.7)", platform, what)
	}
	return nil
}

// Titles implements TitleSource.
func (m *MemoryLibrary) Titles(context.Context, []string) ([]lantern.Title, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]lantern.Title, 0, len(m.titles))
	for _, t := range m.titles {
		out = append(out, t)
	}
	return out, nil
}

// AddTitle adds what the library knows about a game (SPEC.md § 7.1), checked against its schema; a title of
// that platform and id is replaced.
func (m *MemoryLibrary) AddTitle(title lantern.Title) (lantern.Title, error) {
	if err := served(title.Platform, "title "+title.TitleID); err != nil {
		return lantern.Title{}, err
	}
	title.Schema = nil
	if err := checkDefinition("title", title); err != nil {
		return lantern.Title{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.titles[[2]string{title.Platform, title.TitleID}] = title
	m.families["titles"] = true
	m.record("title", title.Platform+"/"+title.TitleID, title.Platform)
	return title, nil
}

// RemoveTitle removes a title; it does nothing for one the library does not hold.
func (m *MemoryLibrary) RemoveTitle(platform, titleID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.titles[[2]string{platform, titleID}]; ok {
		delete(m.titles, [2]string{platform, titleID})
		m.record("title", platform+"/"+titleID, platform)
	}
}

// Homebrew implements HomebrewSource.
func (m *MemoryLibrary) Homebrew(context.Context, []string) ([]lantern.Homebrew, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.homebrew), nil
}

// CheckHomebrew is every reason a server must not serve entry: its schema, its manifests (paths, digest, the
// profile's roots), its signatures, its port's data and its requirements' shapes.
func CheckHomebrew(entry lantern.Homebrew) []string {
	var problems []string
	if err := checkDefinition("homebrew", entry); err != nil {
		problems = append(problems, "schema: "+err.Error())
	}
	for _, p := range append([]lantern.Package{entry.Package}, entry.Packages...) {
		manifest := lantern.ManifestOf(p)
		problems = append(problems, lantern.ManifestProblems(manifest)...)
		if lantern.ManifestSHA256(manifest) != p.ManifestSHA256 {
			problems = append(problems, "manifest_sha256 is not the digest of the manifest")
		}
		if !lantern.ArchOK(p, entry.Platform, "") {
			problems = append(problems, fmt.Sprintf("arch %v on %s", p.Arch, entry.Platform))
		}
		if lantern.ProfileOf(entry.Platform) != nil && len(problems) == 0 {
			if _, err := lantern.PlanInstall(&entry, p); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if entry.Signature != nil {
			if valid, _ := lantern.VerifySignature(&entry, p); !valid {
				problems = append(problems, "a signature that does not verify")
			}
		}
	}
	problems = append(problems, lantern.PortProblems(&entry)...)
	problems = append(problems, lantern.RequiresProblems(&entry)...)
	return problems
}

// AddHomebrew adds a homebrew entry. files maps each package's `file` to the file it serves, which is checked
// against the package and given an address of this library. It is refused when CheckHomebrew finds a reason, a
// file is not its package's, or another entry of the platform has its system_id (SPEC.md § 8.3, L-8.3-7). An
// entry of that platform and id is replaced.
func (m *MemoryLibrary) AddHomebrew(entry lantern.Homebrew, files map[string]File) (lantern.Homebrew, error) {
	if err := served(entry.Platform, "homebrew "+entry.ID); err != nil {
		return lantern.Homebrew{}, err
	}
	entry.Packages = slices.Clone(entry.Packages)
	packages := []*lantern.Package{&entry.Package}
	for i := range entry.Packages {
		packages = append(packages, &entry.Packages[i])
	}
	var added []string
	var chunkErr error
	for _, p := range packages {
		file, ok := files[p.File]
		if !ok {
			continue
		}
		if file.Size != p.Size || file.SHA256 != p.SHA256 {
			return lantern.Homebrew{}, fmt.Errorf("lantern: homebrew %s: %s is not its package's file", entry.ID, p.File)
		}
		ref, cerr := m.chunked(file)
		if cerr != nil {
			chunkErr = cerr
			break
		}
		if ref != nil {
			p.Chunks = ref
		}
		id := randomID("f_", 12)
		added = append(added, id)
		m.mu.Lock()
		m.files[id] = file
		m.mu.Unlock()
		p.File = FilePath(m.base, id)
	}
	fail := func(err error) (lantern.Homebrew, error) {
		m.mu.Lock()
		for _, id := range added {
			delete(m.files, id)
		}
		m.mu.Unlock()
		return lantern.Homebrew{}, err
	}
	if chunkErr != nil {
		return fail(chunkErr)
	}
	entry.Schema = nil
	if problems := CheckHomebrew(entry); len(problems) > 0 {
		return fail(fmt.Errorf("lantern: homebrew %s/%s: %s", entry.Platform, entry.ID, strings.Join(problems[:min(3, len(problems))], "; ")))
	}
	if clash := m.systemIDTaken(entry); clash != "" {
		return fail(fmt.Errorf("lantern: homebrew %s/%s: its system_id is %s's too (L-8.3-7)", entry.Platform, entry.ID, clash))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.homebrew, func(e lantern.Homebrew) bool { return e.Platform == entry.Platform && e.ID == entry.ID })
	if i >= 0 {
		m.homebrew[i] = entry
	} else {
		m.homebrew = append(m.homebrew, entry)
	}
	m.families["homebrew"] = true
	m.announce(LibraryChange{Family: "homebrew", Platform: entry.Platform, Ratings: entry.Ratings})
	return entry, nil
}

// systemIDTaken is the id of the entry of the same platform that has entry's system_id, or "".
func (m *MemoryLibrary) systemIDTaken(entry lantern.Homebrew) string {
	if entry.SystemID == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, other := range m.homebrew {
		if other.Platform == entry.Platform && other.ID != entry.ID && other.SystemID != nil && *other.SystemID == *entry.SystemID {
			return other.ID
		}
	}
	return ""
}

// maxArchiveExpanded bounds what an archive may inflate to, all its entries together.
var maxArchiveExpanded int64 = 16 << 30

// MakePackage is a homebrew's package from its file's bytes, and the file to serve: an archive's manifest read
// from it, a single file's path given by the profile (Annex A), none for a format the platform's installer
// installs (whose manifest is empty). Only an archive carries `manifest`. Its `file` is a placeholder that
// AddHomebrew replaces: pass {package.File: file} as its files. fileName is the name of an overlay or another
// file whose place holds {file}.
func MakePackage(data []byte, format, platform, homebrewID, fileName string, arch []string) (lantern.Package, File, error) {
	file := FileOfBytes(data)
	p := lantern.Package{Format: format, File: "sha256:" + file.SHA256, Size: file.Size, SHA256: file.SHA256, Arch: arch}
	var manifest []lantern.ManifestEntry
	if format == "zip" {
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return lantern.Package{}, File{}, err
		}
		manifest = []lantern.ManifestEntry{}
		left := maxArchiveExpanded
		for _, f := range archive.File {
			if f.FileInfo().IsDir() {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return lantern.Package{}, File{}, err
			}
			// hashed as it inflates, never held: a few kilobytes can inflate to gigabytes
			h := sha256.New()
			n, err := io.Copy(h, io.LimitReader(r, left+1))
			r.Close()
			if err != nil {
				return lantern.Package{}, File{}, err
			}
			if n > left {
				return lantern.Package{}, File{}, fmt.Errorf("lantern: the archive inflates beyond %d bytes", maxArchiveExpanded)
			}
			left -= n
			manifest = append(manifest, lantern.ManifestEntry{Path: "/" + f.Name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
		}
		p.Manifest = manifest
	} else if prof := lantern.ProfileOf(platform); prof != nil {
		if place, ok := prof.HomebrewFormats[format]; ok && place != lantern.FormatArchive && place != lantern.FormatSystem {
			path := strings.NewReplacer("{id}", homebrewID, "{file}", fileName).Replace(place)
			p.Path = &path
			manifest = []lantern.ManifestEntry{{Path: path, Size: file.Size, SHA256: file.SHA256}}
		}
	}
	p.ManifestSHA256 = lantern.ManifestSHA256(manifest)
	return p, file, nil
}

// Cheats implements CheatSource.
func (m *MemoryLibrary) Cheats(context.Context) ([]lantern.CheatSet, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.cheats), nil
}

// CheatFile implements CheatSource.
func (m *MemoryLibrary) CheatFile(_ context.Context, id string) (File, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if f, ok := m.cheatFiles[id]; ok {
		return f, nil
	}
	return File{}, NotFound("No such cheat set.")
}

// AddCheat adds a cheat set from its text (SPEC.md § 10). buildID and note may be empty.
func (m *MemoryLibrary) AddCheat(platform, titleID, buildID, source, note, text string) (lantern.CheatSet, error) {
	return m.putCheat("cs_"+randomID("", 9), CheatInput{Platform: platform, TitleID: titleID, BuildID: buildID, Source: source, Note: note, Text: text})
}

func (m *MemoryLibrary) putCheat(id string, in CheatInput) (lantern.CheatSet, error) {
	if err := served(in.Platform, "a cheat set"); err != nil {
		return lantern.CheatSet{}, err
	}
	if len(in.Text) > lantern.MaxCheatSet {
		return lantern.CheatSet{}, fmt.Errorf("lantern: a cheat set is %d bytes at most", lantern.MaxCheatSet)
	}
	file := FileOfBytes([]byte(in.Text))
	file.ContentType = "text/plain; charset=utf-8"
	updated := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	cheat := lantern.CheatSet{ID: id, Platform: in.Platform, TitleID: in.TitleID, Updated: &updated, Size: file.Size, SHA256: file.SHA256}
	if in.BuildID != "" {
		cheat.BuildID = &in.BuildID
	}
	if in.Source != "" {
		cheat.Source = &in.Source
	}
	if in.Note != "" {
		cheat.Note = &in.Note
	}
	if err := checkDefinition("cheat_set", cheat); err != nil {
		return lantern.CheatSet{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := slices.IndexFunc(m.cheats, func(c lantern.CheatSet) bool { return c.ID == id }); i >= 0 {
		m.cheats[i] = cheat
	} else {
		m.cheats = append(m.cheats, cheat)
	}
	m.cheatFiles[id] = file
	m.families["cheats"] = true
	m.announce(LibraryChange{Family: "cheats", Platform: cheat.Platform, TitleID: cheat.TitleID})
	return cheat, nil
}

// WriteCheat implements CheatWriter (with Options.CheatWrites).
func (m *MemoryLibrary) WriteCheat(_ context.Context, in CheatInput) (lantern.CheatSet, error) {
	id := in.Replacing
	if id == "" {
		id = "cs_" + randomID("", 9)
	}
	return m.putCheat(id, in)
}

// DeleteCheat implements CheatWriter.
func (m *MemoryLibrary) DeleteCheat(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.cheats, func(c lantern.CheatSet) bool { return c.ID == id })
	if i < 0 {
		return false, nil
	}
	gone := m.cheats[i]
	m.cheats = slices.Delete(m.cheats, i, i+1)
	delete(m.cheatFiles, id)
	m.announce(LibraryChange{Family: "cheats", Platform: gone.Platform, TitleID: gone.TitleID})
	return true, nil
}

// Sections implements SectionSource.
func (m *MemoryLibrary) Sections(context.Context, []string) ([]lantern.Section, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.sections), nil
}

// AddSection adds a shelf the library curates (SPEC.md § 6.5): its id, its title, the ids of its apps in
// order. One of an id that exists is replaced.
func (m *MemoryLibrary) AddSection(id, title string, apps []string) (lantern.Section, error) {
	section := lantern.Section{ID: id, Title: title, Apps: slices.Clone(apps)}
	if section.Apps == nil {
		section.Apps = []string{}
	}
	doc := lantern.Sections{Schema: lantern.Schema, Sections: []lantern.Section{section}}
	raw, err := doc.MarshalJSON()
	if err != nil {
		return lantern.Section{}, err
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: "sections"})
	if err != nil {
		return lantern.Section{}, err
	}
	problems, err := schema.Validate("sections", value)
	if err != nil {
		return lantern.Section{}, err
	}
	if len(problems) > 0 {
		return lantern.Section{}, fmt.Errorf("lantern: section %s: %s", id, strings.Join(problems[:min(3, len(problems))], "; "))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := slices.IndexFunc(m.sections, func(s lantern.Section) bool { return s.ID == id }); i >= 0 {
		m.sections[i] = section
	} else {
		m.sections = append(m.sections, section)
	}
	m.families["sections"] = true
	return section, nil
}

// RemoveSection removes a shelf.
func (m *MemoryLibrary) RemoveSection(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sections = slices.DeleteFunc(m.sections, func(s lantern.Section) bool { return s.ID == id })
}

var imageTypes = map[string]string{"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp", "gif": "image/gif"}

// AddMedia serves an image on this library's origin and returns its name, <sha256>.<extension>: the `url` of a
// title's image is <base>/v1/media/<name>, with `sha256` set (SPEC.md § 7.1). The image's ContentType is the
// extension's.
func (m *MemoryLibrary) AddMedia(image File, extension string) (string, error) {
	kind, ok := imageTypes[extension]
	if !ok {
		return "", errors.New("lantern: an image is a png, jpg, webp or gif, its extension saying which")
	}
	image.ContentType = kind
	name := image.SHA256 + "." + extension
	m.mu.Lock()
	defer m.mu.Unlock()
	m.media[name] = image
	return name, nil
}

// Media implements MediaSource.
func (m *MemoryLibrary) Media(_ context.Context, name string) (File, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if f, ok := m.media[name]; ok {
		return f, nil
	}
	return File{}, NotFound("No such image.")
}
