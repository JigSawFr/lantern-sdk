// SPDX-License-Identifier: MIT

package server_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The families of titles, changes, sections, homebrew and cheats (SPEC.md § 6.4, § 6.5, § 7, § 8, § 10), and the
// rating caps that hide what they serve (§ 5.6).

const (
	kidsTitle   = "0100AA0000010000"
	matureTitle = "0100BB0000010000"
	plainTitle  = "0100CC0000010000"
)

type shelf struct {
	*fixture
	lib   *server.MemoryLibrary
	apps  map[string]lantern.App // by title id
	media string
}

func rated(system, rating string) []lantern.Rating {
	return []lantern.Rating{{System: system, Rating: rating}}
}

// newShelf is a library of three games (rated for 7, rated for 18, unrated) with their apps, a homebrew each of
// two kinds, cheat sets, a shelf and an image, behind accounts: tokens "kid" (a cap of age 12), "strict" (the
// same, hiding what is unrated), "grown" (no cap).
func newShelf(t *testing.T, opts server.Options) *shelf {
	t.Helper()
	lib := server.NewMemoryLibrary("/api/lantern", server.WithJournal(0))
	sh := &shelf{lib: lib, apps: map[string]lantern.App{}}
	for _, g := range []struct {
		id, name string
		ratings  []lantern.Rating
	}{{kidsTitle, "Kind Game", rated("PEGI", "7")}, {matureTitle, "Grim Game", rated("PEGI", "18")}, {plainTitle, "Plain Game", nil}} {
		title := lantern.Title{Platform: "switch", TitleID: g.id, Name: g.name, Ratings: g.ratings}
		if g.id == kidsTitle || g.id == matureTitle {
			image := server.FileOfBytes([]byte("image of " + g.name))
			name, err := lib.AddMedia(image, "png")
			if err != nil {
				t.Fatal(err)
			}
			title.Icon = &lantern.Image{URL: "/api/lantern/v1/media/" + name, SHA256: &image.SHA256}
			if g.id == matureTitle {
				sh.media = name
			}
		}
		if _, err := lib.AddTitle(title); err != nil {
			t.Fatal(err)
		}
		app, err := lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: g.id, AppID: g.id, Type: "base", Name: &g.name, Format: "nsp"}, []byte("bytes of "+g.name))
		if err != nil {
			t.Fatal(err)
		}
		sh.apps[g.id] = app
		if _, err := lib.AddCheat("switch", g.id, "0123456789ABCDEF", "Test list", "", "[Lives]\n04000000 0011A0B0 00000063\n"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := lib.AddSection("all", "Everything", []string{sh.apps[kidsTitle].ID, sh.apps[matureTitle].ID, sh.apps[plainTitle].ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := lib.AddSection("grim", "Grim", []string{sh.apps[matureTitle].ID}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []struct {
		id, name string
		ratings  []lantern.Rating
	}{{"org.example.nightlight", "Night Light", nil}, {"org.example.grimtool", "Grim Tool", rated("PEGI", "18")}} {
		p, file, err := server.MakePackage([]byte("tool "+h.id), "nro", "switch", h.id, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lib.AddHomebrew(lantern.Homebrew{ID: h.id, Platform: "switch", Kind: ptr("tool"), Name: h.name, Version: "1.0.0", Build: 100,
			Ratings: h.ratings, Package: p}, map[string]server.File{p.File: file}); err != nil {
			t.Fatal(err)
		}
	}
	accounts := server.NewMemoryAccounts(server.User{Name: "home", Scopes: []string{"library", "cheats", "cheats.write"}})
	scopes := []string{"library", "cheats", "cheats.write"}
	for token, cap := range map[string]*lantern.RatingCap{
		"et_kid":    {Age: ptr(int64(12))},
		"et_strict": {Age: ptr(int64(12)), Unrated: ptr("hide")},
		"et_grown":  nil,
	} {
		if _, err := accounts.AddToken(token, "home", token, scopes, server.IssueOptions{RatingCap: cap}); err != nil {
			t.Fatal(err)
		}
	}
	opts.Accounts = accounts
	sh.fixture = newFixtureOver(t, lib, opts)
	return sh
}

func (s *shelf) as(token, method, path string, body []byte) response {
	s.t.Helper()
	headers := []string{"Authorization", "Bearer " + token}
	if body != nil {
		headers = append(headers, "Content-Type", "application/json")
	}
	return s.do(method, "/api/lantern/v1"+path, body, headers...)
}

func titleIDs(t *testing.T, r response) []string {
	t.Helper()
	var doc lantern.Titles
	r.json(t, &doc)
	var out []string
	for _, title := range doc.Titles {
		out = append(out, title.TitleID)
	}
	return out
}

func TestFamiliesAreOffered(t *testing.T) {
	sh := newShelf(t, server.Options{Public: true})
	var hello lantern.Handshake
	sh.get("/").json(t, &hello)
	for _, f := range []string{"library", "titles", "changes", "sections", "homebrew"} {
		if hello.Features[f] != 1 {
			t.Errorf("%s is offered to anyone: %v", f, hello.Features)
		}
	}
	if hello.Features["cheats"] != 0 {
		t.Errorf("cheats need their scope: %v", hello.Features)
	}
	r := sh.as("et_kid", "GET", "/", nil)
	r.json(t, &hello)
	if hello.Features["cheats"] != 1 {
		t.Errorf("cheats are offered to a token that may read them: %v", hello.Features)
	}
	if !slices.Equal(hello.Platforms, []string{"switch"}) {
		t.Errorf("platforms: %v", hello.Platforms)
	}
	sh.get("/cheats").problem(t, 401, "unauthorized")
}

func TestRatingCapHidesEverywhere(t *testing.T) {
	sh := newShelf(t, server.Options{CheatWrites: true})
	mature := sh.apps[matureTitle]
	var apps lantern.AppsPage
	sh.as("et_kid", "GET", "/apps", nil).json(t, &apps)
	if len(apps.Items) != 2 || *apps.Total != 2 {
		t.Errorf("a capped token sees two apps: %d of %d", len(apps.Items), *apps.Total)
	}
	sh.as("et_strict", "GET", "/apps", nil).json(t, &apps)
	if len(apps.Items) != 1 || apps.Items[0].TitleID != kidsTitle {
		t.Errorf("a cap that hides the unrated sees one: %+v", apps.Items)
	}
	sh.as("et_grown", "GET", "/apps", nil).json(t, &apps)
	if len(apps.Items) != 3 {
		t.Errorf("no cap, every app: %d", len(apps.Items))
	}
	// A file of a hidden app is not there, as if the server had none.
	sh.as("et_kid", "GET", strings.TrimPrefix(mature.File, "/api/lantern/v1"), nil).problem(t, 404, "not_found")
	if r := sh.as("et_grown", "GET", strings.TrimPrefix(mature.File, "/api/lantern/v1"), nil); r.StatusCode != 200 {
		t.Errorf("the file for no cap: %d", r.StatusCode)
	}
	// What is missing leaves the hidden out.
	var missing lantern.AppsPage
	sh.as("et_kid", "POST", "/apps/missing?platform=switch", []byte(`{"schema":1,"installed":[],"want":["base"]}`)).json(t, &missing)
	if len(missing.Items) != 2 {
		t.Errorf("missing: %d", len(missing.Items))
	}
	// Titles: hidden ids are unknown, and a hidden sheet is a 404.
	r := sh.as("et_kid", "GET", "/titles?ids="+kidsTitle+","+matureTitle+","+plainTitle, nil)
	var doc lantern.Titles
	r.json(t, &doc)
	if !slices.Equal(titleIDs(t, r), []string{kidsTitle, plainTitle}) || !slices.Equal(doc.Unknown, []string{matureTitle}) {
		t.Errorf("titles: %v unknown %v", titleIDs(t, r), doc.Unknown)
	}
	sh.as("et_kid", "GET", "/titles/"+matureTitle, nil).problem(t, 404, "not_found")
	if r := sh.as("et_kid", "GET", "/titles/"+kidsTitle, nil); r.StatusCode != 200 {
		t.Errorf("a title below the cap: %d", r.StatusCode)
	}
	sh.as("et_strict", "GET", "/titles/"+plainTitle, nil).problem(t, 404, "not_found")
	// Images, like the titles that show them.
	sh.as("et_kid", "GET", "/media/"+sh.media, nil).problem(t, 404, "not_found")
	if r := sh.as("et_grown", "GET", "/media/"+sh.media, nil); r.StatusCode != 200 || !strings.Contains(r.Header.Get("Cache-Control"), "immutable") ||
		!strings.HasPrefix(r.Header.Get("Cache-Control"), "private") {
		t.Errorf("an image: %d %q", r.StatusCode, r.Header.Get("Cache-Control"))
	}
	// Homebrew.
	var page lantern.HomebrewPage
	sh.as("et_kid", "GET", "/homebrew", nil).json(t, &page)
	if len(page.Items) != 1 || *page.Total != 1 || page.Items[0].ID != "org.example.nightlight" {
		t.Errorf("homebrew: %+v", page.Items)
	}
	sh.as("et_kid", "GET", "/homebrew/org.example.grimtool", nil).problem(t, 404, "not_found")
	// GET and HEAD on the POST route are 405 with Allow: POST, not an entry named "updates" (SPEC.md § 2.4).
	for _, method := range []string{"GET", "HEAD"} {
		r := sh.as("et_kid", method, "/homebrew/updates", nil)
		if r.StatusCode != 405 || r.Header.Get("Allow") != "POST" {
			t.Errorf("%s /homebrew/updates: %d, Allow %q", method, r.StatusCode, r.Header.Get("Allow"))
		}
	}
	sh.as("et_kid", "POST", "/homebrew/updates?platform=switch", []byte(`{"schema":1,"installed":[{"id":"org.example.grimtool","build":1}]}`)).json(t, &page)
	if len(page.Items) != 0 {
		t.Errorf("updates: %+v", page.Items)
	}
	// Cheats, and their text.
	var sets lantern.CheatSets
	sh.as("et_kid", "GET", "/cheats", nil).json(t, &sets)
	if len(sets.Cheats) != 2 {
		t.Errorf("cheats: %d", len(sets.Cheats))
	}
	sh.as("et_grown", "GET", "/cheats", nil).json(t, &sets)
	var hidden string
	for _, c := range sets.Cheats {
		if c.TitleID == matureTitle {
			hidden = c.ID
		}
	}
	sh.as("et_kid", "GET", "/cheats/"+hidden, nil).problem(t, 404, "not_found")
	if r := sh.as("et_grown", "GET", "/cheats/"+hidden, nil); r.StatusCode != 200 || !strings.HasPrefix(string(r.body), "[Lives]") {
		t.Errorf("the text of a set: %d %q", r.StatusCode, r.body)
	}
	body := `{"schema":1,"platform":"switch","title_id":"` + matureTitle + `","build_id":"FEDCBA9876543210","source":"Kid","text":"[x]\n"}`
	sh.as("et_kid", "POST", "/cheats", []byte(body)).problem(t, 404, "not_found")
	// Sections: the shelf of nothing the caller sees is left out.
	var shelves lantern.Sections
	sh.as("et_kid", "GET", "/sections", nil).json(t, &shelves)
	if len(shelves.Sections) != 1 || len(shelves.Sections[0].Apps) != 2 {
		t.Errorf("sections: %+v", shelves.Sections)
	}
	sh.as("et_grown", "GET", "/sections", nil).json(t, &shelves)
	if len(shelves.Sections) != 2 {
		t.Errorf("sections without a cap: %+v", shelves.Sections)
	}
	sh.as("et_grown", "GET", "/sections?platform=3ds", nil).json(t, &shelves)
	if len(shelves.Sections) != 0 {
		t.Errorf("sections of another platform: %+v", shelves.Sections)
	}
}

func TestChangesAndTitleChanges(t *testing.T) {
	sh := newShelf(t, server.Options{})
	var changes lantern.Changes
	sh.as("et_grown", "GET", "/changes", nil).json(t, &changes)
	if len(changes.Added)+len(changes.Removed) != 0 || changes.Since == "" {
		t.Fatalf("without since: no apps and a token: %+v", changes)
	}
	token := changes.Since
	name := "Fresh Game"
	fresh, err := sh.lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: "0100DD0000010000", AppID: "0100DD0000010000", Type: "base", Name: &name, Format: "nsp"}, []byte("fresh"))
	if err != nil {
		t.Fatal(err)
	}
	sh.lib.RemoveApp(sh.apps[plainTitle].ID)
	sh.as("et_grown", "GET", "/changes?since="+token, nil).json(t, &changes)
	if len(changes.Added) != 1 || changes.Added[0].ID != fresh.ID || !slices.Equal(changes.Removed, []string{sh.apps[plainTitle].ID}) {
		t.Errorf("since the token: %+v", changes)
	}
	if next := changes.Since; next == token {
		t.Error("a change gives a new token")
	}
	sh.as("et_grown", "GET", "/changes?since="+changes.Since, nil).json(t, &changes)
	if len(changes.Added)+len(changes.Removed) != 0 {
		t.Errorf("from the latest token: nothing: %+v", changes)
	}
	// A token the server never gave is 400, one of another kind too.
	sh.as("et_grown", "GET", "/changes?since=nonsense", nil).problem(t, 400, "bad_request")
	var titleToken lantern.TitleChanges
	sh.as("et_grown", "GET", "/titles/changes", nil).json(t, &titleToken)
	sh.as("et_grown", "GET", "/changes?since="+titleToken.Since, nil).problem(t, 400, "bad_request")
	// Titles: one added, one removed, one changed.
	if _, err := sh.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: "0100DD0000010000", Name: "Fresh Game"}); err != nil {
		t.Fatal(err)
	}
	sh.lib.RemoveTitle("switch", plainTitle)
	if _, err := sh.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: kidsTitle, Name: "Kind Game, again", Ratings: rated("PEGI", "7")}); err != nil {
		t.Fatal(err)
	}
	sh.as("et_grown", "GET", "/titles/changes?since="+titleToken.Since, nil).json(t, &titleToken)
	var got []string
	for _, title := range titleToken.Titles {
		got = append(got, title.TitleID)
	}
	if !slices.Equal(got, []string{kidsTitle, "0100DD0000010000"}) || len(titleToken.Removed) != 1 || titleToken.Removed[0].TitleID != plainTitle || titleToken.More {
		t.Errorf("title changes: %+v", titleToken)
	}
	// A cap hides the changed titles it hides.
	sh.as("et_kid", "GET", "/titles/changes", nil).json(t, &titleToken)
	token = titleToken.Since
	if _, err := sh.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: matureTitle, Name: "Grim Game", Ratings: rated("PEGI", "18"), Summary: ptr("changed")}); err != nil {
		t.Fatal(err)
	}
	sh.as("et_kid", "GET", "/titles/changes?since="+token, nil).json(t, &titleToken)
	if len(titleToken.Titles) != 0 {
		t.Errorf("a hidden title is not a change: %+v", titleToken.Titles)
	}
}

func TestJournalForgets(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern", server.WithJournal(2))
	f := newFixtureOver(t, lib, server.Options{})
	var changes lantern.Changes
	f.get("/changes").json(t, &changes)
	old := changes.Since
	for _, id := range []string{"0100DD0000010000", "0100DD0000020000", "0100DD0000030000"} {
		if _, err := lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: id, AppID: id, Type: "base", Format: "nsp"}, []byte(id)); err != nil {
			t.Fatal(err)
		}
	}
	f.get("/changes?since="+old).problem(t, 410, "gone")
	f.get("/changes").json(t, &changes)
	if r := f.get("/changes?since=" + changes.Since); r.StatusCode != 200 {
		t.Errorf("the latest token holds: %d", r.StatusCode)
	}
	// A library without a journal has no /changes; its title changes are gone to any token.
	plain := server.NewMemoryLibrary("/api/lantern")
	if _, err := plain.AddTitle(lantern.Title{Platform: "switch", TitleID: kidsTitle, Name: "Kind Game"}); err != nil {
		t.Fatal(err)
	}
	g := newFixtureOver(t, plain, server.Options{})
	g.get("/changes").problem(t, 404, "not_found")
	g.get("/titles/changes?since=anything").problem(t, 410, "gone")
	var doc lantern.TitleChanges
	g.get("/titles/changes").json(t, &doc)
	if len(doc.Titles) != 0 || doc.More || doc.Since == "" {
		t.Errorf("title changes without a journal: %+v", doc)
	}
}

func TestTitlesRoutes(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	for _, p := range []string{"android", "linux"} {
		if _, err := lib.AddTitle(lantern.Title{Platform: p, TitleID: "org.example.shared", Name: "Shared on " + p}); err != nil {
			t.Fatal(err)
		}
	}
	f := newFixtureOver(t, lib, server.Options{})
	f.get("/titles/org.example.shared").problem(t, 400, "bad_request")
	var title lantern.Title
	f.get("/titles/org.example.shared?platform=linux").json(t, &title)
	if title.Platform != "linux" || title.Schema == nil || *title.Schema != 1 {
		t.Errorf("a title: %+v", title)
	}
	f.get("/titles/org.example.nothing").problem(t, 404, "not_found")
	var doc lantern.Titles
	f.get("/titles?ids=org.example.shared,org.example.shared,none").json(t, &doc)
	if len(doc.Titles) != 2 || !slices.Equal(doc.Unknown, []string{"none"}) {
		t.Errorf("bulk: %+v", doc)
	}
	f.get("/titles").problem(t, 400, "bad_request")
	f.get("/titles?ids=,").problem(t, 400, "bad_request")
	f.get("/titles?ids=bad%20id").problem(t, 400, "bad_request")
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = "id" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	f.get("/titles?ids="+strings.Join(ids, ",")).problem(t, 400, "bad_request")
	if r := f.get("/titles?ids=" + strings.Join(ids[:100], ",")); r.StatusCode != 200 {
		t.Errorf("100 ids are the most: %d", r.StatusCode)
	}
	// A title is checked against its schema.
	if _, err := lib.AddTitle(lantern.Title{Platform: "switch", TitleID: kidsTitle, Name: "x", Genres: []string{"adventure"}, Players: &lantern.Players{Min: ptr(int64(-1))}}); err == nil {
		t.Error("a title that breaks its schema is refused")
	}
	if _, err := lib.AddTitle(lantern.Title{Platform: "web", TitleID: "x", Name: "x"}); err == nil {
		t.Error("nothing is of the platform web")
	}
}

func TestHomebrewRoutes(t *testing.T) {
	f := newFixture(t, server.Options{})
	var page lantern.HomebrewPage
	f.get("/homebrew?platform=switch&kind=game").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].ID != "org.example.mothclock" {
		t.Errorf("kind game: %+v", page.Items)
	}
	f.get("/homebrew?platform=switch&genre=puzzle&q=MOTH").json(t, &page)
	if len(page.Items) != 1 {
		t.Errorf("genre and q: %+v", page.Items)
	}
	f.get("/homebrew?kind=Game").problem(t, 400, "bad_request")
	f.get("/homebrew?genre=9").problem(t, 400, "bad_request")
	f.get("/homebrew?sort=added").problem(t, 400, "bad_request")
	f.get("/homebrew?kind=wizard").json(t, &page)
	if len(page.Items) != 0 || *page.Total != 0 {
		t.Errorf("an unknown kind is an empty page: %+v", page)
	}
	// A listing has no manifest; the entry has it, the same digest.
	f.get("/homebrew?platform=switch&q=star").json(t, &page)
	if len(page.Items) != 1 || page.Items[0].Package.Manifest != nil || page.Items[0].Package.ManifestSHA256 == "" {
		t.Fatalf("the listing: %+v", page.Items)
	}
	var entry lantern.Homebrew
	f.get("/homebrew/org.example.starjar?platform=switch").json(t, &entry)
	if len(entry.Package.Manifest) != 2 || entry.Package.ManifestSHA256 != page.Items[0].Package.ManifestSHA256 ||
		lantern.ManifestSHA256(entry.Package.Manifest) != entry.Package.ManifestSHA256 {
		t.Errorf("the entry: %+v", entry.Package)
	}
	if valid, signed := lantern.VerifySignature(&entry, entry.Package); !valid || !signed {
		t.Error("the demo's signature verifies")
	}
	f.get("/homebrew/org.example.starjar").problem(t, 400, "bad_request") // switch and 3ds
	f.get("/homebrew/org.example.nothing").problem(t, 404, "not_found")
	f.get("/homebrew/Not_An_Id").problem(t, 404, "not_found")
	// Pages: the cursor goes on, in name order.
	var names []string
	cursor := ""
	for range 20 {
		f.get("/homebrew?page_size=2"+cursor).json(t, &page)
		for _, e := range page.Items {
			names = append(names, e.Name)
		}
		if page.Next == nil {
			break
		}
		cursor = "&cursor=" + *page.Next
	}
	if len(names) != 7 || !slices.IsSortedFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) }) {
		t.Errorf("pages: %v", names)
	}
	// Updates: what is above the installed build, on the platform named.
	post := func(path, body string) response {
		return f.do("POST", "/api/lantern/v1"+path, []byte(body), "Content-Type", "application/json")
	}
	r := post("/homebrew/updates?platform=switch", `{"schema":1,"installed":[{"id":"org.example.starjar","build":10100},{"id":"org.example.mothclock","build":400}]}`)
	r.json(t, &page)
	if len(page.Items) != 1 || page.Items[0].ID != "org.example.starjar" {
		t.Errorf("updates: %+v", page.Items)
	}
	post("/homebrew/updates", `{"schema":1,"installed":[]}`).problem(t, 400, "bad_request")
	post("/homebrew/updates?platform=switch", `{"schema":1,"installed":[{"id":"Bad","build":1}]}`).problem(t, 400, "bad_request")
	post("/homebrew/updates?platform=switch", `{"schema":1}`).problem(t, 400, "bad_request")
}

func TestHomebrewIsChecked(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	p, file, err := server.MakePackage([]byte("tool"), "nro", "switch", "org.example.tool", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if *p.Path != "/switch/org.example.tool/org.example.tool.nro" || p.ManifestSHA256 != lantern.ManifestSHA256([]lantern.ManifestEntry{{Path: *p.Path, Size: file.Size, SHA256: file.SHA256}}) {
		t.Errorf("a single file's package: %+v", p)
	}
	entry := lantern.Homebrew{ID: "org.example.tool", Platform: "switch", Kind: ptr("tool"), Name: "Tool", Version: "1", Build: 1, Package: p}
	files := map[string]server.File{p.File: file}
	if _, err := lib.AddHomebrew(entry, files); err != nil {
		t.Fatal(err)
	}
	bad := entry
	bad.Package.ManifestSHA256 = strings.Repeat("0", 64)
	if _, err := lib.AddHomebrew(bad, files); err == nil {
		t.Error("a manifest whose digest is wrong is refused")
	}
	mismatched := server.FileOfBytes([]byte("other"))
	if _, err := lib.AddHomebrew(entry, map[string]server.File{p.File: mismatched}); err == nil {
		t.Error("a file that is not the package's is refused")
	}
	// Two entries of a platform do not share a system_id (L-8.3-7).
	one, f1, _ := server.MakePackage([]byte("a"), "apk", "android", "org.example.a", "", nil)
	two, f2, _ := server.MakePackage([]byte("b"), "apk", "android", "org.example.b", "", nil)
	if _, err := lib.AddHomebrew(lantern.Homebrew{ID: "org.example.a", Platform: "android", Kind: ptr("tool"), Name: "A", Version: "1", Build: 1, SystemID: ptr("org.example.a"), Package: one}, map[string]server.File{one.File: f1}); err != nil {
		t.Fatal(err)
	}
	if _, err := lib.AddHomebrew(lantern.Homebrew{ID: "org.example.b", Platform: "android", Kind: ptr("tool"), Name: "B", Version: "1", Build: 1, SystemID: ptr("org.example.a"), Package: two}, map[string]server.File{two.File: f2}); err == nil {
		t.Error("a system_id taken by another entry is refused")
	}
	// An unsigned entry under a wrong signature is refused.
	signed := entry
	signed.ID = "org.example.signed"
	signed.Signature = &lantern.Signature{Alg: "ed25519", PublicKey: strings.Repeat("A", 43) + "=", Value: strings.Repeat("A", 86) + "=="}
	if _, err := lib.AddHomebrew(signed, files); err == nil {
		t.Error("a signature that does not verify is refused")
	}
}

func TestCheatWrites(t *testing.T) {
	sh := newShelf(t, server.Options{CheatWrites: true})
	write := func(method, path, body string) response {
		return sh.as("et_grown", method, path, []byte(body))
	}
	set := func(text, source string) string {
		raw, _ := json.Marshal(map[string]any{"schema": 1, "platform": "switch", "title_id": kidsTitle, "build_id": "AAAA1111BBBB2222", "source": source, "text": text})
		return string(raw)
	}
	r := write("POST", "/cheats", set("[Moon]\n04000000 00ABC010 0000FFFF\n", "Writer"))
	if r.StatusCode != 201 {
		t.Fatalf("POST: %d %s", r.StatusCode, r.body)
	}
	var made lantern.CheatSet
	r.json(t, &made)
	if made.ID == "" || made.Size != 34 || made.Note != nil {
		t.Errorf("the new set: %+v", made)
	}
	write("POST", "/cheats", set("[Moon]\n", "Writer")).problem(t, 409, "conflict")
	if r := write("PUT", "/cheats/"+made.ID, set("[Sun]\n04000000 00ABC010 0000FFFF\n", "Writer")); r.StatusCode != 204 {
		t.Errorf("PUT: %d %s", r.StatusCode, r.body)
	}
	if r := sh.as("et_grown", "GET", "/cheats/"+made.ID, nil); !strings.HasPrefix(string(r.body), "[Sun]") || r.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("the text after PUT: %q", r.body)
	}
	write("PUT", "/cheats/"+made.ID, set("[Sun]\n", "Another")).problem(t, 400, "bad_request")
	write("POST", "/cheats", set("not a cheat\n", "Writer2")).problem(t, 400, "bad_request")
	write("POST", "/cheats", set("[x]\n", "")).problem(t, 400, "bad_request")
	write("POST", "/cheats", set("[x]\x01\n", "Writer3")).problem(t, 400, "bad_request")
	write("POST", "/cheats", strings.Replace(set("[x]\n", "Writer4"), `"AAAA1111BBBB2222"`, `"no"`, 1)).problem(t, 400, "bad_request")
	write("POST", "/cheats", strings.Replace(set("[x]\n", "Writer5"), `"switch"`, `"web"`, 1)).problem(t, 400, "bad_request")
	big := strings.Repeat("04000000 00ABC010 0000FFFF\n", 41000)
	write("POST", "/cheats", set(big, "Big")).problem(t, 413, "too_large")
	if r := write("DELETE", "/cheats/"+made.ID, ""); r.StatusCode != 204 {
		t.Errorf("DELETE: %d", r.StatusCode)
	}
	write("DELETE", "/cheats/"+made.ID, "").problem(t, 404, "not_found")
	// A token without the scope is refused; a server that does not take writes answers 405.
	readOnly := newShelf(t, server.Options{})
	readOnly.as("et_grown", "POST", "/cheats", []byte(set("[x]\n", "Writer"))).problem(t, 405, "bad_request")
	readOnly.as("et_grown", "DELETE", "/cheats/anything", nil).problem(t, 405, "bad_request")
}

func TestCheatWritesNeedTheScope(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	if _, err := lib.AddCheat("switch", kidsTitle, "0123456789ABCDEF", "Test", "", "[x]\n"); err != nil {
		t.Fatal(err)
	}
	accounts := server.NewMemoryAccounts(server.User{Name: "home", Scopes: []string{"library", "cheats", "cheats.write"}})
	if _, err := accounts.AddToken("et_reader", "home", "reader", []string{"library", "cheats"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	f := newFixtureOver(t, lib, server.Options{Accounts: accounts, CheatWrites: true})
	body := `{"schema":1,"platform":"switch","title_id":"` + kidsTitle + `","build_id":"AAAA1111BBBB2222","text":"[x]\n"}`
	f.do("POST", "/api/lantern/v1/cheats", []byte(body), "Authorization", "Bearer et_reader", "Content-Type", "application/json").problem(t, 403, "forbidden")
	f.do("POST", "/api/lantern/v1/cheats", []byte(body), "Content-Type", "application/json").problem(t, 401, "unauthorized")
}

// narrowed is a library that names the families it offers.
type narrowed struct{ *server.MemoryLibrary }

func (narrowed) Families() []string { return []string{"titles"} }

func TestFamilySourceNarrows(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern", server.WithJournal(0))
	if _, err := lib.AddCheat("switch", kidsTitle, "0123456789ABCDEF", "Test", "", "[x]\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := lib.AddTitle(lantern.Title{Platform: "switch", TitleID: kidsTitle, Name: "Kind Game"}); err != nil {
		t.Fatal(err)
	}
	f := newFixtureOver(t, narrowed{lib}, server.Options{})
	var hello lantern.Handshake
	f.get("/").json(t, &hello)
	if hello.Features["titles"] != 1 || hello.Features["changes"] != 0 || hello.Features["cheats"] != 0 {
		t.Errorf("features: %v", hello.Features)
	}
	f.get("/changes").problem(t, 404, "not_found")
	f.get("/cheats").problem(t, 404, "not_found")
	f.get("/homebrew").problem(t, 404, "not_found")
	if r := f.get("/titles/" + kidsTitle); r.StatusCode != http.StatusOK {
		t.Errorf("titles: %d", r.StatusCode)
	}
}

func TestRoutesTellMethods(t *testing.T) {
	f := newFixture(t, server.Options{})
	r := f.do("POST", "/api/lantern/v1/titles/changes", nil)
	r.problem(t, 405, "bad_request")
	if allow := r.Header.Get("Allow"); !strings.Contains(allow, "GET") {
		t.Errorf("Allow: %q", allow)
	}
	// A literal segment beats an entry id: GET on the POST route is a 405 (SPEC.md § 2.4).
	r = f.do("GET", "/api/lantern/v1/homebrew/updates", nil)
	r.problem(t, 405, "bad_request")
	if allow := r.Header.Get("Allow"); allow != "POST" {
		t.Errorf("Allow: %q", allow)
	}
}
