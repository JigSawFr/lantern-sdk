// SPDX-License-Identifier: MIT

// Package demo is a small fictional library: games and an Android app that do not exist, for the
// server's tests and the conformance runs (cmd/lantern-demo). The bytes of a file are made from its
// name, so they are the same on each run, and are no real game's.
package demo

import (
	"crypto/sha256"
	"fmt"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/server"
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
func Library() (*server.MemoryLibrary, error) {
	lib := server.NewMemoryLibrary(Base)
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
	if _, err := lib.AddAppBytes(android, Blob("lumen-android", 2048)); err != nil {
		return nil, err
	}
	return lib, nil
}

func ptr[T any](v T) *T { return &v }

// Credentials are a device's token and the key that binds it (SPEC.md § 5.4).
type Credentials struct {
	Token string
	Key   *lantern.SigningKey
}

// User is the demo's account: it holds the scope `library`.
const User = "lea"

// Accounts is a store with the demo's account and one device of it, whose token is bound to a key
// made now, for the conformance suite's `--token` and `--key`.
func Accounts() (*server.MemoryAccounts, Credentials, error) {
	accounts := server.NewMemoryAccounts(server.User{Name: User, Scopes: []string{"library"}})
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		return nil, Credentials{}, err
	}
	token := server.NewToken()
	if _, err := accounts.AddToken(token, User, "Demo console", []string{"library"}, server.IssueOptions{Key: key.Public()}); err != nil {
		return nil, Credentials{}, err
	}
	return accounts, Credentials{Token: token, Key: key}, nil
}
