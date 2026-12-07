// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Save backups (SPEC.md § 9), and end-to-end encrypted ones (§ 9.4), which the server keeps as they come.

// SaveKinds are a save's kinds (SPEC.md § 9.1).
var SaveKinds = []string{"account", "device", "bcat", "cache", "other"}

var (
	slotForm  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	keyIDForm = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// zipStarts are the first bytes of a zip: a file's record, or the end of an empty archive (Annex A).
	zipStarts = [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06")}
)

const saveMagic = "LTNE2E01"

// SaveLimits are the limits of save backups, announced in the handshake (SPEC.md § 4.2, § 9): Body is the largest
// save sent in one request (`limits.save_body`), Size the largest at all (`limits.save_size`), Kept the backups
// kept per title, platform and account (`limits.saves_kept_per_title`), Chunk an upload's `chunk_size`, and Upload
// how long an upload may take before it is gone. The zero value is 8 MiB, 1 GiB, 10, 1 MiB and 24 hours.
type SaveLimits struct {
	Body, Size int64
	Kept       int
	Chunk      int64
	Upload     time.Duration
}

func (l SaveLimits) withDefaults() (SaveLimits, error) {
	if l.Body == 0 {
		l.Body = 8 << 20
	}
	if l.Size == 0 {
		l.Size = 1 << 30
	}
	if l.Kept == 0 {
		l.Kept = 10
	}
	if l.Chunk == 0 {
		l.Chunk = 1 << 20
	}
	if l.Upload == 0 {
		l.Upload = 24 * time.Hour
	}
	if l.Body < 1 || l.Body > l.Size || l.Kept < 1 || l.Chunk < 1 || l.Chunk > l.Size || l.Chunk > lantern.MaxUploadChunk || l.Upload < 0 {
		return l, errors.New("lantern: SaveLimits: 1 <= Body <= Size, Kept and Chunk 1 or more (a Chunk within Size and lantern.MaxUploadChunk, 16 MiB)")
	}
	return l, nil
}

// UploadSession is a resumable upload (SPEC.md § 9.3): the account that opened it, the backup it makes (its
// platform, title and fields, with the Size and SHA256 announced; its save id and creation time are given when it
// ends), when it is gone, and how many bytes the store holds.
type UploadSession struct {
	ID, User string
	Save     lantern.Save
	Expires  time.Time
	Offset   int64
}

// SaveStore is where a server keeps save backups and the uploads under way. It keeps bytes and documents: the
// server does the protocol's work (the fields, the digests, the limits, the pruning beyond Kept, the zip or the
// encrypted header), under its own lock, so a store need not be safe against itself. MemorySaves holds them in
// memory.
type SaveStore interface {
	// Saves are the account's backups, the oldest kept first.
	Saves(ctx context.Context, user string) ([]lantern.Save, error)
	// Archive is a backup's bytes, as kept; false when the account has none of that id.
	Archive(ctx context.Context, user, saveID string) (File, bool, error)
	// Keep keeps a new backup sent in one request.
	Keep(ctx context.Context, user string, save lantern.Save, data []byte) error
	// Drop removes a backup; false when the account has none of that id.
	Drop(ctx context.Context, user, saveID string) (bool, error)
	OpenUpload(ctx context.Context, session UploadSession) error
	// Upload is an upload under way, with the bytes held now as its Offset; nil when unknown.
	Upload(ctx context.Context, id string) (*UploadSession, error)
	Uploads(ctx context.Context) ([]UploadSession, error)
	// Append adds a chunk at the end of the upload and returns its new offset.
	Append(ctx context.Context, id string, data []byte) (int64, error)
	// UploadDigest is the SHA-256 of the bytes received, in lower-case hex, and their first 16 bytes.
	UploadDigest(ctx context.Context, id string) (string, []byte, error)
	// KeepUpload makes the upload's bytes the backup save; the upload is gone.
	KeepUpload(ctx context.Context, id string, save lantern.Save) error
	// Abandon drops an upload and its bytes.
	Abandon(ctx context.Context, id string) error
	// Forget erases an account's backups and uploads (SPEC.md § 5.7).
	Forget(ctx context.Context, user string) error
}

// MemorySaves is a SaveStore in memory.
type MemorySaves struct {
	mu      sync.Mutex
	saves   map[string][]memorySave
	uploads map[string]*memoryUpload
}

type memorySave struct {
	save lantern.Save
	data []byte
}

type memoryUpload struct {
	session UploadSession
	data    []byte
}

// NewMemorySaves is an empty store.
func NewMemorySaves() *MemorySaves {
	return &MemorySaves{saves: map[string][]memorySave{}, uploads: map[string]*memoryUpload{}}
}

// Saves implements SaveStore.
func (m *MemorySaves) Saves(_ context.Context, user string) ([]lantern.Save, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]lantern.Save, 0, len(m.saves[user]))
	for _, s := range m.saves[user] {
		out = append(out, s.save)
	}
	return out, nil
}

// Archive implements SaveStore.
func (m *MemorySaves) Archive(_ context.Context, user, saveID string) (File, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.saves[user] {
		if s.save.SaveID == saveID {
			f := FileOfBytes(s.data)
			f.ContentType = "application/zip"
			if s.save.Encryption != nil {
				f.ContentType = "application/octet-stream"
			}
			return f, true, nil
		}
	}
	return File{}, false, nil
}

// Keep implements SaveStore.
func (m *MemorySaves) Keep(_ context.Context, user string, save lantern.Save, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	save.Schema = nil
	m.saves[user] = append(m.saves[user], memorySave{save, slices.Clone(data)})
	return nil
}

// Drop implements SaveStore.
func (m *MemorySaves) Drop(_ context.Context, user, saveID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := slices.DeleteFunc(slices.Clone(m.saves[user]), func(s memorySave) bool { return s.save.SaveID == saveID })
	found := len(kept) != len(m.saves[user])
	m.saves[user] = kept
	return found, nil
}

// OpenUpload implements SaveStore.
func (m *MemorySaves) OpenUpload(_ context.Context, session UploadSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	session.Offset = 0
	m.uploads[session.ID] = &memoryUpload{session: session}
	return nil
}

// Upload implements SaveStore.
func (m *MemorySaves) Upload(_ context.Context, id string) (*UploadSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uploads[id]
	if u == nil {
		return nil, nil
	}
	out := u.session
	out.Offset = int64(len(u.data))
	return &out, nil
}

// Uploads implements SaveStore.
func (m *MemorySaves) Uploads(context.Context) ([]UploadSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []UploadSession
	for _, u := range m.uploads {
		s := u.session
		s.Offset = int64(len(u.data))
		out = append(out, s)
	}
	return out, nil
}

// Append implements SaveStore.
func (m *MemorySaves) Append(_ context.Context, id string, data []byte) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uploads[id]
	if u == nil {
		return 0, errors.New("lantern: no such upload")
	}
	u.data = append(u.data, data...)
	return int64(len(u.data)), nil
}

// UploadDigest implements SaveStore.
func (m *MemorySaves) UploadDigest(_ context.Context, id string) (string, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uploads[id]
	if u == nil {
		return "", nil, errors.New("lantern: no such upload")
	}
	return lantern.SHA256Hex(u.data), slices.Clone(u.data[:min(16, len(u.data))]), nil
}

// KeepUpload implements SaveStore.
func (m *MemorySaves) KeepUpload(_ context.Context, id string, save lantern.Save) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.uploads[id]
	if u == nil {
		return errors.New("lantern: no such upload")
	}
	delete(m.uploads, id)
	save.Schema = nil
	m.saves[u.session.User] = append(m.saves[u.session.User], memorySave{save, u.data})
	return nil
}

// Abandon implements SaveStore.
func (m *MemorySaves) Abandon(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.uploads, id)
	return nil
}

// Forget implements SaveStore.
func (m *MemorySaves) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.saves, user)
	for id, u := range m.uploads {
		if u.session.User == user {
			delete(m.uploads, id)
		}
	}
	return nil
}

// textHeader reads a header of UTF-8 text, percent-encoded (SPEC.md § 9.2): nil when absent.
func textHeader(r *http.Request, name string, limit int) (*string, *Problem) {
	raw := r.Header.Get(name)
	if raw == "" {
		return nil, nil
	}
	value, err := url.PathUnescape(raw)
	if err != nil || !utf8.ValidString(value) {
		return nil, badRequest(name + " is UTF-8, percent-encoded.")
	}
	if lantern.Printable(value, limit) != value {
		return nil, badRequest(name + ": " + strconv.Itoa(limit) + " bytes at most, without control characters.")
	}
	if value == "" {
		return nil, nil
	}
	return &value, nil
}

// saveTarget is the platform a save is written for, 400 without one (L-4.3-4), and the title id checked in its form.
func (s *Server) saveTarget(r *http.Request, titleID string) (string, *Problem) {
	platform, p := platformOf(r, nil, true)
	if p != nil {
		return "", p
	}
	if platform == "web" || !titleIDOK(platform, titleID) {
		return "", badRequest("Not a title id of " + platform + ".")
	}
	return platform, nil
}

// encryptionOf checks a backup's encryption (SPEC.md § 9.4): of lantern-save-e2e-1 with a key id, 400 for another
// and for any when the server keeps no encrypted backup (L-9.4-5).
func (s *Server) encryptionOf(e *lantern.Encryption) (*lantern.Encryption, *Problem) {
	if e == nil {
		return nil, nil
	}
	if !s.encrypted {
		return nil, badRequest("This server keeps no encrypted backup (SPEC.md § 9.4).")
	}
	if e.Scheme != lantern.SaveScheme || !keyIDForm.MatchString(e.KeyID) {
		return nil, badRequest("encryption is {scheme: " + lantern.SaveScheme + ", key_id: 16 hex digits} (SPEC.md § 9.4).")
	}
	return &lantern.Encryption{Scheme: e.Scheme, KeyID: e.KeyID}, nil
}

// backup is a backup's document, its fields checked (SPEC.md § 9.1, § 13); its save id and creation time given.
func (s *Server) backup(r *http.Request, platform, titleID string, size int64, sha256 string, kind, slot *string,
	version *int64, profile, note *string, encryption *lantern.Encryption) (lantern.Save, *Problem) {
	if kind != nil && !slices.Contains(SaveKinds, *kind) {
		return lantern.Save{}, badRequest("kind is " + strings.Join(SaveKinds, ", ") + ".")
	}
	if slot != nil && !slotForm.MatchString(*slot) {
		return lantern.Save{}, badRequest("slot is 1 to 64 letters, digits, '.', '_' and '-'.")
	}
	if version != nil && *version < 0 {
		return lantern.Save{}, badRequest("game_version_code is an integer, 0 or more.")
	}
	for _, f := range []struct {
		v     *string
		limit int
		what  string
	}{{profile, lantern.MaxProfile, "profile"}, {note, lantern.MaxNote, "note"}} {
		if f.v != nil && lantern.Printable(*f.v, f.limit) != *f.v {
			return lantern.Save{}, badRequest(f.what + ": " + strconv.Itoa(f.limit) + " bytes at most, without control characters.")
		}
	}
	save := lantern.Save{Platform: platform, TitleID: titleID, SaveID: randomID("s_", 9), Created: utc(s.now()), Size: size, SHA256: sha256,
		Slot: slot, Kind: kind, GameVersionCode: version, Encryption: encryption}
	if profile != nil && *profile != "" {
		save.Profile = profile
	}
	if note != nil && *note != "" {
		save.Note = note
	}
	if name := callerOf(r).device; name != "" {
		save.Device = &name
	}
	return save, nil
}

// checkArchive checks a backup's first bytes (SPEC.md § 9.1, § 9.4): a zip in clear; encrypted, the header of
// lantern-save-e2e-1 with its key id, nothing more being read of it. 400 otherwise.
func checkArchive(head []byte, e *lantern.Encryption) *Problem {
	if e != nil {
		if len(head) < 16 || string(head[:8]) != saveMagic || !bytes.Equal(head[8:16], keyIDBytes(e.KeyID)) {
			return badRequest("An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4).")
		}
		return nil
	}
	for _, start := range zipStarts {
		if bytes.HasPrefix(head, start) {
			return nil
		}
	}
	return badRequest("A save is a zip archive (SPEC.md § 9.1).")
}

func keyIDBytes(id string) []byte {
	out := make([]byte, 0, 8)
	for i := 0; i+1 < len(id); i += 2 {
		n, err := strconv.ParseUint(id[i:i+2], 16, 8)
		if err != nil {
			return nil
		}
		out = append(out, byte(n))
	}
	return out
}

// readBytes reads a request's body up to limit bytes: 413 beyond it.
func readBytes(r *http.Request, limit int64, what string) ([]byte, *Problem) {
	if r.Body == nil {
		return nil, nil
	}
	if r.ContentLength > limit {
		return nil, NewProblem(413, "too_large", what)
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, badRequest("The body could not be read.")
	}
	if int64(len(data)) > limit {
		return nil, NewProblem(413, "too_large", what)
	}
	return data, nil
}

// checkDigest checks a body against its Content-Digest (RFC 9530) when it has one: 400 when it is not one this
// server reads, 422 `digest_mismatch` when the body does not match it.
func checkDigest(r *http.Request, body []byte) *Problem {
	header := r.Header.Get("Content-Digest")
	if header == "" {
		return nil
	}
	announced := lantern.DigestSHA256(header)
	if announced == "" {
		return badRequest("Content-Digest gives no sha-256 this server reads.")
	}
	if announced != lantern.SHA256Hex(body) {
		return digestMismatch("The body does not match its Content-Digest.")
	}
	return nil
}

func digestMismatch(detail string) *Problem {
	p := NewProblem(422, "digest_mismatch", detail)
	p.Title = "Digest mismatch"
	return p
}

// kept follows a backup that was kept: the oldest beyond Kept per title and platform are dropped (SPEC.md § 9.1).
// Called under the saves' lock.
func (s *Server) kept(r *http.Request, owner string, save lantern.Save) error {
	all, err := s.saves.Saves(r.Context(), owner)
	if err != nil {
		return err
	}
	same := slices.DeleteFunc(all, func(o lantern.Save) bool { return o.Platform != save.Platform || o.TitleID != save.TitleID })
	for _, old := range same[:max(0, len(same)-s.saveLimits.Kept)] {
		if _, err := s.saves.Drop(r.Context(), owner, old.SaveID); err != nil {
			return err
		}
	}
	// a backup kept (SPEC.md § 18.2): the account's streams are told of it
	s.emit("save", map[string]any{"schema": lantern.Schema, "platform": save.Platform, "title_id": save.TitleID, "save_id": save.SaveID,
		"created": save.Created, "device": deviceOf(r, save)}, owner, save.Platform, save.TitleID)
	return nil
}

// deviceOf is the device a backup came from: the one it names, else the paired device that sent it.
func deviceOf(r *http.Request, save lantern.Save) string {
	if save.Device != nil {
		return *save.Device
	}
	return callerOf(r).device
}

// handleSaves is GET <base>/v1/saves?platform=&title_id= (SPEC.md § 9.1): the account's backups, newest first per
// title (L-9.1-1).
func (s *Server) handleSaves(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	titleID := q["title_id"]
	if titleID != "" && !lantern.CoreIDPattern.MatchString(titleID) {
		return badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
	}
	s.savesMu.Lock()
	all, err := s.saves.Saves(r.Context(), callerOf(r).name)
	s.savesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	found := slices.DeleteFunc(all, func(o lantern.Save) bool {
		return (platform != "" && o.Platform != platform) || (titleID != "" && o.TitleID != titleID)
	})
	slices.Reverse(found) // the later kept first among those of one second
	slices.SortStableFunc(found, func(a, b lantern.Save) int { return strings.Compare(b.Created, a.Created) })
	slices.SortStableFunc(found, func(a, b lantern.Save) int {
		if c := strings.Compare(a.Platform, b.Platform); c != 0 {
			return c
		}
		return strings.Compare(a.TitleID, b.TitleID)
	})
	s.writeJSON(w, r, http.StatusOK, lantern.Saves{Schema: lantern.Schema, Saves: orEmpty(found)})
	return nil
}

// handleSavePost is POST <base>/v1/saves/{title_id}: a save in one request (SPEC.md § 9.2).
func (s *Server) handleSavePost(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	titleID := argsOf(r)[0]
	platform, p := s.saveTarget(r, titleID)
	if p != nil {
		return p
	}
	header := r.Header.Get("Content-Digest")
	if header == "" {
		return badRequest("Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).")
	}
	announced := lantern.DigestSHA256(header)
	if announced == "" {
		return badRequest("Content-Digest gives no sha-256 this server reads.")
	}
	var version *int64
	if v := strings.TrimSpace(r.Header.Get("Lantern-Game-Version")); r.Header.Get("Lantern-Game-Version") != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || strings.TrimLeft(v, "0123456789") != "" {
			return badRequest("Lantern-Game-Version is an integer.")
		}
		version = &n
	}
	var encryption *lantern.Encryption
	if text := r.Header.Get("Lantern-Save-Encryption"); text != "" {
		scheme, params, _ := strings.Cut(text, ";")
		fields := map[string]string{}
		for _, part := range strings.Split(params, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		if encryption, p = s.encryptionOf(&lantern.Encryption{Scheme: strings.TrimSpace(scheme), KeyID: fields["key_id"]}); p != nil {
			return p
		}
	}
	profile, p := textHeader(r, "Lantern-Profile", lantern.MaxProfile)
	if p != nil {
		return p
	}
	note, p := textHeader(r, "Lantern-Note", lantern.MaxNote)
	if p != nil {
		return p
	}
	var kind, slot *string
	if v := r.Header.Get("Lantern-Save-Kind"); v != "" {
		kind = &v
	}
	if v := r.Header.Get("Lantern-Save-Slot"); v != "" {
		slot = &v
	}
	body, p := readBytes(r, s.saveLimits.Body, "At most "+strconv.FormatInt(s.saveLimits.Body, 10)+" bytes in one request: upload it (SPEC.md § 9.3).")
	if p != nil {
		return p
	}
	save, p := s.backup(r, platform, titleID, int64(len(body)), announced, kind, slot, version, profile, note, encryption)
	if p != nil {
		return p
	}
	if lantern.SHA256Hex(body) != announced {
		return digestMismatch("The body does not match its Content-Digest.")
	}
	if p := checkArchive(body[:min(16, len(body))], encryption); p != nil {
		return p
	}
	owner := callerOf(r).name
	s.savesMu.Lock()
	defer s.savesMu.Unlock()
	if err := s.saves.Keep(r.Context(), owner, save, body); err != nil {
		return s.fail(r, err)
	}
	if err := s.kept(r, owner, save); err != nil {
		return s.fail(r, err)
	}
	save.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, save)
	return nil
}

// purgeUploads drops the uploads not finished in time (SPEC.md § 9.3). Called under the saves' lock.
func (s *Server) purgeUploads(ctx context.Context) error {
	uploads, err := s.saves.Uploads(ctx)
	if err != nil {
		return err
	}
	for _, u := range uploads {
		if !u.Expires.After(s.now()) {
			if err := s.saves.Abandon(ctx, u.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// handleUploadOpen is POST <base>/v1/saves/{title_id}/uploads (SPEC.md § 9.3).
func (s *Server) handleUploadOpen(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.UploadRequest](r, "An upload is {schema, size, sha256, kind?, slot?, …}.")
	if p != nil {
		return p
	}
	titleID := argsOf(r)[0]
	platform, p := s.saveTarget(r, titleID)
	if p != nil {
		return p
	}
	if doc.Size < 0 || !lantern.SHA256Pattern.MatchString(doc.SHA256) {
		return badRequest("size is an integer, 0 or more, and sha256 a lower-case hex SHA-256.")
	}
	if doc.Size > s.saveLimits.Size {
		return NewProblem(413, "too_large", "A save is "+strconv.FormatInt(s.saveLimits.Size, 10)+" bytes at most here.")
	}
	encryption, p := s.encryptionOf(doc.Encryption)
	if p != nil {
		return p
	}
	save, p := s.backup(r, platform, titleID, doc.Size, doc.SHA256, doc.Kind, doc.Slot, doc.GameVersionCode, doc.Profile, doc.Note, encryption)
	if p != nil {
		return p
	}
	expires := s.now().Add(s.saveLimits.Upload).UTC()
	session := UploadSession{ID: randomID("u_", 18), User: callerOf(r).name, Save: save, Expires: expires}
	s.savesMu.Lock()
	err := s.purgeUploads(r.Context())
	if err == nil {
		err = s.saves.OpenUpload(r.Context(), session)
	}
	s.savesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	address := s.base + "/v1/uploads/" + session.ID
	w.Header().Set("Location", address)
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusCreated, lantern.Upload{Schema: lantern.Schema, Upload: address, ChunkSize: s.saveLimits.Chunk, Offset: 0,
		Expires: utc(expires)})
	return nil
}

// handleUpload is HEAD, PATCH and DELETE <base>/v1/uploads/{id}: where an upload stands, a chunk of it, its
// abandonment (SPEC.md § 9.3). Only the account that opened it sees it.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) *Problem {
	id, owner := argsOf(r)[0], callerOf(r).name
	s.savesMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.savesMu.Unlock()
		}
	}()
	session, p := s.uploadOf(r, id, owner)
	if p != nil {
		return p
	}
	switch r.Method {
	case http.MethodDelete:
		if err := s.saves.Abandon(r.Context(), id); err != nil {
			return s.fail(r, err)
		}
		return noContent(w, r)
	case http.MethodHead:
		h := w.Header()
		h.Set("Upload-Offset", strconv.FormatInt(session.Offset, 10))
		h.Set("Upload-Length", strconv.FormatInt(session.Save.Size, 10))
		h.Set("Lantern-Chunk-Size", strconv.FormatInt(s.saveLimits.Chunk, 10)) // SPEC.md § 9.3
		h.Set("Cache-Control", "no-store")
		return noContent(w, r)
	}
	// A chunk is read, and its digest checked, without the lock: a body that comes slowly holds up this
	// upload only. The upload is then looked at again, for it may have moved while the body came.
	s.savesMu.Unlock()
	locked = false
	at, chunk, p := s.readChunk(r)
	if p != nil {
		return p
	}
	s.savesMu.Lock()
	locked = true
	if session, p = s.uploadOf(r, id, owner); p != nil {
		return p
	}
	return s.uploadChunk(w, r, session, at, chunk)
}

// uploadOf is the upload id of owner, under the saves' lock: an expired one is dropped, and one that is not
// owner's is not found.
func (s *Server) uploadOf(r *http.Request, id, owner string) (*UploadSession, *Problem) {
	session, err := s.saves.Upload(r.Context(), id)
	if err != nil {
		return nil, s.fail(r, err)
	}
	if session != nil && !session.Expires.After(s.now()) {
		if err := s.saves.Abandon(r.Context(), id); err != nil {
			return nil, s.fail(r, err)
		}
		session = nil
	}
	if session == nil || session.User != owner {
		return nil, NotFound("No such upload: it finished, expired or was abandoned.")
	}
	return session, nil
}

// readChunk is a chunk's offset and bytes, checked against its own Content-Digest.
func (s *Server) readChunk(r *http.Request) (int64, []byte, *Problem) {
	if _, p := query(r); p != nil {
		return 0, nil, p
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/offset+octet-stream" {
		return 0, nil, badRequest("A chunk is application/offset+octet-stream (SPEC.md § 9.3).")
	}
	offset := strings.TrimSpace(r.Header.Get("Upload-Offset"))
	at, err := strconv.ParseInt(offset, 10, 64)
	if err != nil || at < 0 || strings.TrimLeft(offset, "0123456789") != "" {
		return 0, nil, badRequest("Upload-Offset is the chunk's offset, an integer.")
	}
	chunk, p := readBytes(r, s.saveLimits.Chunk, "A chunk is "+strconv.FormatInt(s.saveLimits.Chunk, 10)+" bytes at most here.")
	if p != nil {
		return 0, nil, p
	}
	if p := checkDigest(r, chunk); p != nil {
		return 0, nil, p
	}
	return at, chunk, nil
}

// uploadChunk keeps a chunk read by readChunk, under the saves' lock.
func (s *Server) uploadChunk(w http.ResponseWriter, r *http.Request, session *UploadSession, at int64, chunk []byte) *Problem {
	if at != session.Offset {
		p := NewProblem(409, "conflict", "This upload is at "+strconv.FormatInt(session.Offset, 10)+": resume from there.")
		p.Header = http.Header{"Upload-Offset": {strconv.FormatInt(session.Offset, 10)}}
		return p
	}
	if session.Offset+int64(len(chunk)) > session.Save.Size {
		return badRequest("This chunk goes past the upload's size, " + strconv.FormatInt(session.Save.Size, 10) + " bytes.")
	}
	ctx := r.Context()
	now, err := s.saves.Append(ctx, session.ID, chunk)
	if err != nil {
		return s.fail(r, err)
	}
	h := w.Header()
	if now < session.Save.Size {
		h.Set("Upload-Offset", strconv.FormatInt(now, 10))
		h.Set("Cache-Control", "no-store")
		return noContent(w, r)
	}
	digest, head, err := s.saves.UploadDigest(ctx, session.ID)
	if err != nil {
		return s.fail(r, err)
	}
	var refused *Problem
	if digest != session.Save.SHA256 {
		refused = digestMismatch("The archive's SHA-256 is not the one announced; the upload was discarded.")
	} else {
		refused = checkArchive(head, session.Save.Encryption)
	}
	if refused != nil {
		if err := s.saves.Abandon(ctx, session.ID); err != nil {
			return s.fail(r, err)
		}
		return refused
	}
	save := session.Save
	save.SaveID, save.Created = randomID("s_", 9), utc(s.now())
	if err := s.saves.KeepUpload(ctx, session.ID, save); err != nil {
		return s.fail(r, err)
	}
	if err := s.kept(r, session.User, save); err != nil {
		return s.fail(r, err)
	}
	h.Set("Upload-Offset", strconv.FormatInt(now, 10))
	save.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, save)
	return nil
}

// handleSaveOne is GET, HEAD and DELETE <base>/v1/saves/{title_id}/{save_id} (SPEC.md § 9.1, L-9.1-3).
func (s *Server) handleSaveOne(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	args := argsOf(r)
	titleID, saveID, owner := args[0], args[1], callerOf(r).name
	s.savesMu.Lock()
	all, err := s.saves.Saves(r.Context(), owner)
	var (
		file  File
		found bool
	)
	if err == nil {
		found = slices.ContainsFunc(all, func(o lantern.Save) bool {
			return o.SaveID == saveID && o.TitleID == titleID && (platform == "" || o.Platform == platform)
		})
		switch {
		case !found:
		case r.Method == http.MethodDelete:
			_, err = s.saves.Drop(r.Context(), owner, saveID)
		default:
			file, found, err = s.saves.Archive(r.Context(), owner, saveID)
		}
	}
	s.savesMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	if !found {
		return NotFound("No such save backup.")
	}
	if r.Method == http.MethodDelete {
		return noContent(w, r)
	}
	return s.serveFile(w, r, file)
}
