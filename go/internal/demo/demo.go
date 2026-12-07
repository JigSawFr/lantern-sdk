// SPDX-License-Identifier: MIT

// Package demo is a small fictional library: games and an Android app that do not exist, for the
// server's tests and the conformance runs (cmd/lantern-demo). The bytes of a file are made from its
// name, so they are the same on each run, and are no real game's.
package demo

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

const (
	// UID is the demo server's uid.
	UID = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"
	// Base is the path its routes live under.
	Base = "/api/lantern"
	// Origin is the origin of the page the conformance suite plays (SPEC.md § 2.5): the demo allows this one.
	Origin = "https://app.example.org"
)

// Blob is size bytes, the same on each run, that are no real game's.
func Blob(label string, size int) []byte {
	out := make([]byte, 0, size+sha256.Size)
	for counter := 0; len(out) < size; counter++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", label, counter)))
		out = append(out, sum[:]...)
	}
	return out[:size]
}

type game struct {
	name, titleID, appID, kind string
	code                       int64
	versionName, format        string
	size                       int
}

// Library is the demo's library: Switch games (a base, two updates and an add-on, a second game,
// variants that need what a device may lack, a package that includes an update, a name with accents)
// and an Android app.
func Library() (*server.MemoryLibrary, error) { return LibraryWith("") }

// LibraryWith is Library with a mirror (SPEC.md § 19.2) for the Android app's file: the address of another server of the
// same bytes (NewMirror), none when empty.
func LibraryWith(mirror string) (*server.MemoryLibrary, error) {
	lib := server.NewMemoryLibrary(Base, server.WithJournal(0), server.WithChunks(0))
	games := []game{
		{"Lumen Drift", "0100AB1200010000", "0100AB1200010000", "base", 0, "1.0.0", "nsp", 5000},
		{"Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 65536, "1.1.0", "nsz", 1200},
		{"Lumen Drift", "0100AB1200010000", "0100AB1200010800", "update", 131072, "1.2.0", "nsz", 1500},
		{"Lumen Drift: Comet Pack", "0100AB1200010000", "0100AB1200011001", "dlc", 0, "", "nsp", 600},
		{"Copper Moth", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.0.0", "xci", 4000},
		{"Copper Moth", "0100CD3400020000", "0100CD3400020800", "update", 196608, "1.3.0", "nsp", 900},
		{"Quiet Tide", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsp", 0},
		{"Éclat du Verger", "0100AA7800040000", "0100AA7800040000", "base", 0, "1.0.0", "nsp", 2500},
	}
	for i, g := range games {
		app := lantern.App{
			Platform: "switch", TitleID: g.titleID, AppID: g.appID, Type: g.kind, VersionCode: g.code,
			Name: &g.name, Format: g.format, Added: ptr(fmt.Sprintf("2026-10-%02dT12:00:00Z", 10+i)),
		}
		if g.versionName != "" {
			app.VersionName = &g.versionName
		}
		if _, err := lib.AddAppBytes(app, Blob(fmt.Sprintf("%sv%d", g.appID, g.code), g.size)); err != nil {
			return nil, err
		}
	}
	// Variants of one game (SPEC.md § 6.1): the same app_id and version_code in another format, one
	// needing the firmware's compression layer; and a package that includes the update it was built from.
	for _, v := range []struct {
		name, titleID, label, format, added string
		size                                int
		requires                            []string
		includes                            []lantern.AppIncludes
		versionName                         string
	}{
		{"Quiet Tide", "0100EF5600030000", "0100EF5600030000v0z", "nsz", "2026-10-16T12:00:00Z", 0, []string{"fs-compression"}, nil, "1.0.0"},
		{"Copper Moth", "0100CD3400020000", "0100CD3400020000v0xcz", "xcz", "2026-10-17T12:00:00Z", 3000,
			[]string{"fs-compression", "sigpatch"}, []lantern.AppIncludes{{AppID: "0100CD3400020800", VersionCode: 196608}}, "1.3.0"},
	} {
		name, versionName := v.name, v.versionName
		app := lantern.App{
			Platform: "switch", TitleID: v.titleID, AppID: v.titleID, Type: "base", Name: &name, VersionName: &versionName,
			Format: v.format, Added: ptr(v.added), Requires: v.requires, Includes: v.includes,
		}
		if _, err := lib.AddAppBytes(app, Blob(v.label, v.size)); err != nil {
			return nil, err
		}
	}
	android := lantern.App{
		Platform: "android", TitleID: "org.example.lumen", AppID: "org.example.lumen", Type: "base", VersionCode: 12,
		Name: ptr("Lumen Android"), VersionName: ptr("1.2"), Format: "apk", Added: ptr("2026-10-20T12:00:00Z"),
	}
	if mirror != "" {
		android.Mirrors = []lantern.Mirror{{URL: mirror}}
	}
	if _, err := lib.AddAppBytes(android, Blob("lumen-android", 2048)); err != nil {
		return nil, err
	}
	if err := addTitles(lib); err != nil {
		return nil, err
	}
	if err := addHomebrew(lib); err != nil {
		return nil, err
	}
	return lib, addShelves(lib)
}

func strs(v ...string) []string { return v }

// addTitles are the sheets of the games: what the library knows of them (SPEC.md § 7.1).
func addTitles(lib *server.MemoryLibrary) error {
	for _, t := range []lantern.Title{
		{Platform: "switch", TitleID: "0100AB1200010000", Name: "Lumen Drift", Language: ptr("en"),
			Publisher: ptr("Northwind Toys"), Developer: ptr("Northwind Toys"), Release: ptr("2025-11-02"),
			Genres: strs("adventure", "puzzle"), Tags: strs("co-op", "space"),
			Players: &lantern.Players{Min: ptr(int64(1)), Max: ptr(int64(2)), Online: ptr(false)},
			Ratings: []lantern.Rating{{System: "PEGI", Rating: "7"}}, Languages: strs("en", "fr"),
			Summary: ptr("Guide a drifting lantern between quiet planets.")},
		{Platform: "switch", TitleID: "0100CD3400020000", Name: "Copper Moth", Release: ptr("2026-02-14"),
			Genres: strs("platformer"), Summary: ptr("A moth of copper looks for the moon.")},
		{Platform: "switch", TitleID: "0100EF5600030000", Name: "Quiet Tide", Release: ptr("2024-06-30"), Genres: strs("simulation")},
		{Platform: "switch", TitleID: "0100AA7800040000", Name: "Éclat du Verger", Release: ptr("2025-09-12"), Genres: strs("simulation")},
		{Platform: "android", TitleID: "org.example.lumen", Name: "Lumen Android", Release: ptr("2026-03-01"), Genres: strs("adventure")},
	} {
		if _, err := lib.AddTitle(t); err != nil {
			return err
		}
	}
	return nil
}

// addShelves are the sections and the cheat sets (SPEC.md § 6.5, § 10).
func addShelves(lib *server.MemoryLibrary) error {
	apps, _ := lib.Apps(context.Background())
	slices.SortFunc(apps, func(a, b lantern.App) int { return -strings.Compare(deref(a.Added), deref(b.Added)) })
	var newest, together []string
	for i, a := range apps {
		if i < 4 {
			newest = append(newest, a.ID)
		}
		if a.TitleID == "0100AB1200010000" {
			together = append(together, a.ID)
		}
	}
	if _, err := lib.AddSection("new", "New this month", newest); err != nil {
		return err
	}
	if _, err := lib.AddSection("co-op", "Play together", together); err != nil {
		return err
	}
	for _, c := range [][6]string{
		{"switch", "0100AB1200010000", "AB12CD34EF560789", "Community list", "Endless lamp oil", "[Endless lamp oil]\n04000000 0011A0B0 00000063\n"},
		{"switch", "0100AB1200010000", "AB12CD34EF560789", "Mira", "", "[Slow comets]\n04000000 0011A0C8 00000001\n"},
		{"switch", "0100CD3400020000", "0123456789ABCDEF", "Community list", "", "[Moon jump]\n04000000 00ABC010 0000FFFF\n"},
	} {
		if _, err := lib.AddCheat(c[0], c[1], c[2], c[3], c[4], c[5]); err != nil {
			return err
		}
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// authorKey is the key the demo's homebrew is signed with (SPEC.md § 8.4): for the demo only, never an author's.
func authorKey() *lantern.SigningKey {
	seed := sha256.Sum256([]byte("Mira's fictional signing key"))
	key, err := lantern.NewSigningKey(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}

// sign signs every package of entry with the demo's key.
func sign(entry *lantern.Homebrew) {
	key := authorKey()
	signature := func(p lantern.Package) *lantern.Signature {
		return &lantern.Signature{Alg: "ed25519", PublicKey: key.PublicBase64(),
			Value: base64.StdEncoding.EncodeToString(key.Sign(lantern.SignedMessage(entry, p)))}
	}
	entry.Signature = signature(entry.Package)
	for i := range entry.Packages {
		entry.Packages[i].Signature = signature(entry.Packages[i])
	}
}

// zipped is an archive of files, in the order given, the same on each run.
func zipped(files ...[2]string) []byte {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, f := range files {
		h := &zip.FileHeader{Name: f[0], Method: zip.Deflate, Modified: time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)}
		h.SetMode(0o644)
		w, err := z.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		_, _ = w.Write([]byte(f[1]))
	}
	_ = z.Close()
	return out.Bytes()
}

// addHomebrew are the entries of the demo's homebrew (SPEC.md § 8): an archive, the same id on another
// platform, a game, an overlay, a port whose data the user brings, a port per architecture, an Android app.
func addHomebrew(lib *server.MemoryLibrary) error {
	add := func(entry lantern.Homebrew, data []byte, format, fileName string, arch []string, signed bool) error {
		files := map[string]server.File{}
		pack := func(data []byte, arch []string) (lantern.Package, error) {
			p, file, err := server.MakePackage(data, format, entry.Platform, entry.ID, fileName, arch)
			files[p.File] = file
			return p, err
		}
		p, err := pack(data, arch)
		if err != nil {
			return err
		}
		entry.Package = p
		if signed {
			sign(&entry)
		}
		_, err = lib.AddHomebrew(entry, files)
		return err
	}
	star := "org.example.starjar"
	starData := zipped([2]string{"switch/" + star + "/starjar.nro", string(Blob("starjar.nro", 700))},
		[2]string{"config/" + star + "/settings.ini", "[jar]\nstars=12\n"})
	if err := add(lantern.Homebrew{ID: star, Platform: "switch", Kind: ptr("tool"), Name: "Star Jar", Author: ptr("Mira"),
		Version: "1.2.0", Build: 10200, License: ptr("MIT"), Summary: ptr("Keep the stars you saw tonight."),
		Genres: strs("education"), Tags: strs("notes"), Updated: ptr("2026-10-29T08:00:00Z"),
		Requires: &lantern.Requires{Text: "Atmosphère 1.7 or later", Min: map[string]any{"atmosphere": "1.7.0"}}},
		starData, "zip", "", nil, true); err != nil {
		return err
	}
	if err := add(lantern.Homebrew{ID: star, Platform: "3ds", Kind: ptr("tool"), Name: "Star Jar", Author: ptr("Mira"),
		Version: "1.1.0", Build: 10100}, Blob("starjar.3dsx", 300), "3dsx", "", nil, false); err != nil {
		return err
	}
	if err := add(lantern.Homebrew{ID: "org.example.mothclock", Platform: "switch", Kind: ptr("game"), Name: "Moth Clock",
		Author: ptr("Oren"), Version: "0.4.0", Build: 400, Genres: strs("puzzle")},
		Blob("mothclock.nro", 400), "nro", "", nil, false); err != nil {
		return err
	}
	if err := add(lantern.Homebrew{ID: "org.example.glowmeter", Platform: "switch", Kind: ptr("overlay"), Name: "Glow Meter",
		Author: ptr("Oren"), Version: "1.0.0", Build: 100,
		Requires: &lantern.Requires{Text: "An overlay loader", Homebrew: []lantern.RequiredHomebrew{{ID: "org.example.overlay-loader", MinBuild: 1}}}},
		Blob("glow.ovl", 256), "ovl", "glowmeter.ovl", nil, false); err != nil {
		return err
	}
	tide := "org.example.tidewalk-port"
	pak := Blob("tide.pak 1.0", 512)
	pakSum := sha256.Sum256(pak)
	if err := add(lantern.Homebrew{ID: tide, Platform: "switch", Kind: ptr("port"), Name: "Tidewalk Port", Author: ptr("Oren"),
		Version: "0.3.0", Build: 300, Genres: strs("adventure"), License: ptr("GPL-2.0-or-later"),
		Port: &lantern.Port{
			Original: lantern.PortOriginal{Name: "Tidewalk", Year: ptr(int64(1999)), Developer: ptr("Northwind Toys")},
			Engine:   lantern.PortEngine{Name: "Shoreline", Version: ptr("0.3.0")},
			DataRoot: "/switch/tidewalk/", Assets: "user_owned",
			RequiresData: []lantern.RequiredData{
				{File: &lantern.RequiredFile{Path: "data/tide.pak", Size: ptr(int64(len(pak))), Hint: "tide.pak, in the folder where Tidewalk is installed.",
					Accept: []lantern.AcceptedVersion{{Label: "1.0", SHA256: ptr(hex.EncodeToString(pakSum[:]))}}}},
				{Group: &lantern.RequiredDataGroup{Optional: ptr(true), OneOf: [][]lantern.RequiredFile{
					{{Path: "music/full.pak", Hint: "From the soundtrack."}},
					{{Path: "music/demo.pak", Hint: "From the free demo."}}}}},
			}}},
		zipped([2]string{"switch/" + tide + "/tidewalk.nro", string(Blob("tidewalk.nro", 500))},
			[2]string{"switch/" + tide + "/readme.txt", "Bring tide.pak from your own copy.\n"}), "zip", "", nil, false); err != nil {
		return err
	}
	harbor := "org.example.harborglow"
	entry := lantern.Homebrew{ID: harbor, Platform: "linux", Kind: ptr("port"), Name: "Harbor Glow", Author: ptr("Mira"),
		Version: "2.0.0", Build: 20000, Genres: strs("simulation"),
		Requires: &lantern.Requires{Text: "glibc 2.30, OpenGL ES 2, 512 MiB", Min: map[string]any{"glibc": "2.30", "ram_mb": int64(512)}, GPU: strs("gles2")},
		Port: &lantern.Port{Original: lantern.PortOriginal{Name: "Harbor Glow"}, Engine: lantern.PortEngine{Name: "Beacon"},
			DataRoot: "/" + harbor + "/data/", Assets: "user_owned",
			RequiresData: []lantern.RequiredData{{File: &lantern.RequiredFile{Path: "HARBOR.PAK", Hint: "From your own copy."}}}}}
	files := map[string]server.File{}
	var packages []lantern.Package
	for _, arch := range [][]string{{"aarch64", "armhf"}, {"x86_64"}} {
		data := zipped([2]string{"Harbor Glow.sh", "#!/bin/sh\nexec ./org.example.harborglow/harbor\n"},
			[2]string{harbor + "/harbor." + arch[0], string(Blob("harbor."+arch[0], 300))})
		p, file, err := server.MakePackage(data, "zip", "linux", harbor, "", arch)
		if err != nil {
			return err
		}
		packages = append(packages, p)
		files[p.File] = file
	}
	entry.Package, entry.Packages = packages[0], packages[1:]
	sign(&entry)
	if _, err := lib.AddHomebrew(entry, files); err != nil {
		return err
	}
	remote := "org.example.mothremote"
	return add(lantern.Homebrew{ID: remote, Platform: "android", Kind: ptr("tool"), Name: "Moth Remote", Author: ptr("Oren"),
		Version: "3.0", Build: 30, SystemID: ptr(remote)}, Blob("remote.apk", 300), "apk", "", strs("aarch64", "armhf"), false)
}

func ptr[T any](v T) *T { return &v }

// Credentials are a device's token and the key that binds it (SPEC.md § 5.4).
type Credentials struct {
	Token string
	Key   *lantern.SigningKey
}

// User is the demo's account: it holds the scopes `library`, `saves`, `cheats`, `cheats.write`, `requests`, `admin`, `sync.read`
// and `sync.write`.
const User = "lea"

var demoScopes = []string{"library", "saves", "cheats", "cheats.write", "requests", "admin", "sync.read", "sync.write"}

// Accounts is a store with the demo's account and one device of it, whose token is bound to a key
// made now, for the conformance suite's `--token` and `--key`.
func Accounts() (*server.MemoryAccounts, Credentials, error) {
	accounts := server.NewMemoryAccounts(server.User{Name: User, Scopes: demoScopes})
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		return nil, Credentials{}, err
	}
	token := server.NewToken()
	if _, err := accounts.AddToken(token, User, "Demo console", demoScopes, server.IssueOptions{Key: key.Public()}); err != nil {
		return nil, Credentials{}, err
	}
	return accounts, Credentials{Token: token, Key: key}, nil
}

// GrantKey is the demo's grant key (SPEC.md § 19.3): made from a fixed seed, so that its public key is the same on each
// run. It is no one's real key.
func GrantKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("lantern-demo grant key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Serve gives opts what the demo offers beyond the library: the events (a line on a stream every 5 seconds at least, which
// keeps a conformance run short), grants for peers and, with accounts, the sync data kept in memory.
func Serve(opts *server.Options, withAccounts bool) {
	opts.Events = &server.EventOptions{Heartbeat: 5, Wait: 30}
	opts.GrantKey = GrantKey()
	if withAccounts {
		opts.Sync = server.NewMemorySync(0)
	}
}

// Mirror is a second server of the demo's files, with no token and no account, for the app that names a mirror
// (SPEC.md § 19.2).
type Mirror struct {
	Server *server.Server
	file   string // the Android app's file, a path
}

// NewMirror is a mirror's server over a library of its own.
func NewMirror() (*Mirror, error) {
	lib, err := Library()
	if err != nil {
		return nil, err
	}
	s, err := server.New(lib, server.Options{UID: "9f2c01aa-5d3e-4b7a-8c1d-2e4f6a8b0c1d", Name: "Demo mirror", Base: Base})
	if err != nil {
		return nil, err
	}
	apps, err := lib.Apps(context.Background())
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if a.Platform == "android" {
			return &Mirror{s, a.File}, nil
		}
	}
	return nil, fmt.Errorf("demo: no Android app")
}

// URL is the address of the Android app's file at the mirror, when the mirror listens at origin (http://127.0.0.1:8092).
func (m *Mirror) URL(origin string) string { return origin + m.file }
