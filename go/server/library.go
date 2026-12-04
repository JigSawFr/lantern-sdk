// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/schema"
)

// Library is what an application implements to be served: the apps it holds (SPEC.md § 6.1) and
// their files (§ 6.6). The server calls it on each request, with the request's context.
//
// Apps returns every app of every platform, each with its sha256 and size known (the library
// hashed the file before it listed it). An app's File is its file's path, FilePath(base, id), or the
// file's id alone, which the server completes with its base. File returns the file of an id, a
// *Problem 404 or 410 (NotFound, Gone) for one it does not know or that expired; any other error is a
// 500.
type Library interface {
	Apps(ctx context.Context) ([]lantern.App, error)
	File(ctx context.Context, id string) (File, error)
}

// FilePath is the path of the file with id, as an app's `file` gives it (SPEC.md § 6.1).
func FilePath(base, id string) string { return base + "/v1/files/" + id }

// MemoryLibrary is a Library held in memory: for the demo, the tests and small servers.
type MemoryLibrary struct {
	base       string
	mu         sync.RWMutex
	apps       []lantern.App
	files      map[string]File // by file id
	titles     map[[2]string]lantern.Title
	homebrew   []lantern.Homebrew
	cheats     []lantern.CheatSet
	cheatFiles map[string]File
	sections   []lantern.Section
	media      map[string]File
	journal    *memoryJournal
	families   map[string]bool
	listeners  []func(int64, []LibraryChange)
	chunkSize  int64
	chunks     map[string][]byte // the chunk indexes by their file's SHA-256, with WithChunks
	// removedTitle remembers the title of an app removed, for the event that tells of it.
	removedTitle map[string]string
}

// NewMemoryLibrary is an empty library whose apps' files are served under base (the server's). It offers the
// family `library`, and, as titles, homebrew, cheat sets and sections are added, theirs (see memory.go).
func NewMemoryLibrary(base string, options ...MemoryOption) *MemoryLibrary {
	m := &MemoryLibrary{base: base, files: map[string]File{}, titles: map[[2]string]lantern.Title{},
		cheatFiles: map[string]File{}, media: map[string]File{}, families: map[string]bool{}, removedTitle: map[string]string{}}
	for _, option := range options {
		option(m)
	}
	return m
}

// Apps implements Library.
func (m *MemoryLibrary) Apps(context.Context) ([]lantern.App, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.apps), nil
}

// File implements Library.
func (m *MemoryLibrary) File(_ context.Context, id string) (File, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if f, ok := m.files[id]; ok {
		return f, nil
	}
	return File{}, NotFound("No such file; read the app again.")
}

func randomID(prefix string, n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic("lantern: no randomness: " + err.Error())
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw)
}

// AddApp adds an app and its file. app needs its platform, title_id, app_id, type, version_code and
// format; its id, size, sha256, added and file are given from the file (the id stays when set).
// The app is checked against its schema; the app as listed is returned.
func (m *MemoryLibrary) AddApp(app lantern.App, file File) (lantern.App, error) {
	if file.SHA256 == "" || file.Open == nil || !lantern.SHA256Pattern.MatchString(file.SHA256) {
		return lantern.App{}, errors.New("lantern: a file needs its SHA-256 (hashed before it is listed) and its bytes")
	}
	if !lantern.IsPlatform(app.Platform) || app.Platform == "web" {
		return lantern.App{}, fmt.Errorf("lantern: %q is not a platform a server serves (SPEC.md Annex A.7)", app.Platform)
	}
	for _, id := range []string{app.TitleID, app.AppID} {
		if !lantern.CoreIDPattern.MatchString(id) {
			return lantern.App{}, fmt.Errorf("lantern: %q is not a title or app id: 1 to 128 letters, digits, '.', '_' and '-'", id)
		}
	}
	if p := lantern.ProfileOf(app.Platform); p != nil && p.TitleID != nil && !p.TitleID.MatchString(app.TitleID) {
		return lantern.App{}, fmt.Errorf("lantern: %q is not a %s title id", app.TitleID, app.Platform)
	}
	fileID := randomID("f_", 12)
	if app.ID == "" {
		app.ID = randomID("a_", 9)
	}
	app.Size, app.SHA256, app.File = file.Size, file.SHA256, FilePath(m.base, fileID)
	if app.Added == nil {
		added := time.Now().UTC().Format("2006-01-02T15:04:05Z")
		app.Added = &added
	}
	chunks, err := m.chunked(file)
	if err != nil {
		return lantern.App{}, err
	}
	if chunks != nil {
		app.Chunks = chunks
	}
	if err := checkApp(app); err != nil {
		return lantern.App{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.apps {
		if a.ID == app.ID {
			return lantern.App{}, fmt.Errorf("lantern: the app id %s is taken", app.ID)
		}
	}
	m.apps = append(m.apps, app)
	m.files[fileID] = file
	m.record("added", app.ID, app.Platform)
	return app, nil
}

// AddAppBytes adds an app whose file is data.
func (m *MemoryLibrary) AddAppBytes(app lantern.App, data []byte) (lantern.App, error) {
	return m.AddApp(app, FileOfBytes(data))
}

// AddAppFile adds an app whose file is the one at path, hashed now.
func (m *MemoryLibrary) AddAppFile(app lantern.App, path string) (lantern.App, error) {
	file, err := FileOfPath(path)
	if err != nil {
		return lantern.App{}, err
	}
	return m.AddApp(app, file)
}

// RemoveApp removes the app with this id and its file; it does nothing for an id it does not hold.
func (m *MemoryLibrary) RemoveApp(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range m.apps {
		if a.ID == id {
			delete(m.files, fileID(a.File))
			m.apps = slices.Delete(m.apps, i, i+1)
			m.removedTitle[a.ID] = a.TitleID
			m.record("removed", a.ID, a.Platform)
			return
		}
	}
}

func fileID(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

// checkApp is every way app breaks its schema (common.json's app) or the limits of SPEC.md § 6.1.
func checkApp(app lantern.App) error {
	if len(app.Requires) > lantern.MaxRequires || len(app.Includes) > lantern.MaxIncludes {
		return fmt.Errorf("lantern: an app has %d requires at most and %d includes", lantern.MaxRequires, lantern.MaxIncludes)
	}
	raw, err := app.MarshalJSON()
	if err != nil {
		return err
	}
	value, err := lantern.LoadJSON(raw, lantern.LoadOptions{Where: "app"})
	if err != nil {
		return err
	}
	problems, err := schema.Definition("app", value)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("lantern: app %s/%s: %s", app.Platform, app.AppID, problems[0])
	}
	return nil
}
