// SPDX-License-Identifier: MIT

package server_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The family `saves`, `encrypted_saves`, `requests` and `admin` (SPEC.md § 5.5, § 5.7, § 9, § 11).

const (
	saveTitle  = "0100ABCD00010000"
	saveTitle2 = "0100ABCD00020000"
)

type keep struct {
	*fixture
	accounts *server.MemoryAccounts
	saves    *server.MemorySaves
	requests *server.MemoryRequests
}

// newKeep is a server with accounts lea (every scope, an admin), sam (saves and requests) and kim (library only),
// each with a token of their name: et_lea, et_sam, et_kim.
func newKeep(t *testing.T, opts server.Options) *keep {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	accounts := server.NewMemoryAccounts(
		server.User{Name: "lea", Scopes: []string{"library", "saves", "requests", "admin"}},
		server.User{Name: "sam", Scopes: []string{"library", "saves", "requests"}},
		server.User{Name: "kim", Scopes: []string{"library"}})
	accounts.SetClock(clk.now)
	for _, d := range []struct {
		user   string
		scopes []string
	}{{"lea", []string{"library", "saves", "requests", "admin"}}, {"sam", []string{"library", "saves", "requests"}}, {"kim", []string{"library"}}} {
		if _, err := accounts.AddToken("et_"+d.user, d.user, d.user+"'s Switch", d.scopes, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	k := &keep{accounts: accounts, saves: server.NewMemorySaves(), requests: server.NewMemoryRequests()}
	opts.Accounts, opts.Now = accounts, clk.now
	if opts.Saves == nil {
		opts.Saves = k.saves
	}
	opts.Requests = k.requests
	k.fixture = newFixture(t, opts)
	k.clk = clk
	return k
}

func (k *keep) as(token, method, path string, body []byte, headers ...string) response {
	k.t.Helper()
	h := append([]string{"Authorization", "Bearer " + token, "Lantern-Platform", "switch"}, headers...)
	return k.do(method, "/api/lantern/v1"+path, body, h...)
}

func (k *keep) json(token, method, path string, doc any, headers ...string) response {
	k.t.Helper()
	body, err := json.Marshal(doc)
	if err != nil {
		k.t.Fatal(err)
	}
	return k.as(token, method, path, body, append([]string{"Content-Type", "application/json"}, headers...)...)
}

func zipOf(t *testing.T, size int) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	f, err := w.Create("save.dat")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte{7}, size)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func digestOf(t *testing.T, data []byte) string {
	t.Helper()
	d, err := lantern.FormatDigest(lantern.SHA256Hex(data))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// post sends a save in one request.
func (k *keep) post(token, title string, data []byte, headers ...string) response {
	return k.as(token, "POST", "/saves/"+title, data, append([]string{"Content-Type", "application/zip", "Content-Digest", digestOf(k.t, data)}, headers...)...)
}

func TestSaveInOneRequest(t *testing.T) {
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: 4096, Kept: 2}})
	data := zipOf(t, 100)
	r := k.post("et_lea", saveTitle, data, "Lantern-Save-Kind", "account", "Lantern-Game-Version", "65536",
		"Lantern-Profile", url.PathEscape("Léa"), "Lantern-Note", url.PathEscape("Chapter 4"), "Lantern-Save-Slot", "slot-1")
	if r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "save")
	var made lantern.Save
	r.json(t, &made)
	if made.Platform != "switch" || made.TitleID != saveTitle || made.Size != int64(len(data)) || made.SHA256 != lantern.SHA256Hex(data) ||
		*made.Kind != "account" || *made.GameVersionCode != 65536 || *made.Profile != "Léa" || *made.Note != "Chapter 4" ||
		*made.Slot != "slot-1" || *made.Device != "lea's Switch" {
		t.Fatalf("the backup is %+v", made)
	}

	// listed, and read back whole, by whoever kept it only
	list := k.as("et_lea", "GET", "/saves", nil)
	list.valid(t, "saves")
	var saves lantern.Saves
	list.json(t, &saves)
	if len(saves.Saves) != 1 || saves.Saves[0].SaveID != made.SaveID || saves.Saves[0].Schema != nil {
		t.Fatalf("saves %+v", saves)
	}
	back := k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil)
	if back.StatusCode != 200 || !bytes.Equal(back.body, data) || back.Header.Get("Content-Type") != "application/zip" ||
		back.Header.Get("Repr-Digest") != digestOf(t, data) {
		t.Fatalf("read back: %d %q", back.StatusCode, back.Header)
	}
	ranged := k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil, "Range", "bytes=0-3")
	if ranged.StatusCode != 206 || !bytes.Equal(ranged.body, data[:4]) {
		t.Fatalf("a range of a backup: %d", ranged.StatusCode)
	}
	k.as("et_sam", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil).problem(t, 404, "not_found")
	k.as("et_sam", "DELETE", "/saves/"+saveTitle+"/"+made.SaveID, nil).problem(t, 404, "not_found")
	var other lantern.Saves
	k.as("et_sam", "GET", "/saves", nil).json(t, &other)
	if len(other.Saves) != 0 {
		t.Fatalf("sam sees %+v", other)
	}

	// the oldest beyond saves_kept_per_title go
	k.clk.advance(time.Minute)
	second := k.post("et_lea", saveTitle, zipOf(t, 200))
	k.clk.advance(time.Minute)
	third := k.post("et_lea", saveTitle, zipOf(t, 300))
	other2 := k.post("et_lea", saveTitle2, zipOf(t, 50))
	for _, r := range []response{second, third, other2} {
		if r.StatusCode != 201 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
	}
	var kept lantern.Saves
	k.as("et_lea", "GET", "/saves", nil).json(t, &kept)
	var ids []string
	for _, s := range kept.Saves {
		ids = append(ids, s.TitleID+":"+strconv.FormatInt(s.Size, 10))
	}
	var secondDoc, thirdDoc lantern.Save
	second.json(t, &secondDoc)
	third.json(t, &thirdDoc)
	if len(kept.Saves) != 3 || kept.Saves[0].SaveID != thirdDoc.SaveID || kept.Saves[1].SaveID != secondDoc.SaveID ||
		kept.Saves[2].TitleID != saveTitle2 {
		t.Fatalf("two kept for the first title, newest first, then the second title's: %v", ids)
	}
	k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil).problem(t, 404, "not_found")
	var filtered lantern.Saves
	k.as("et_lea", "GET", "/saves?title_id="+saveTitle2, nil).json(t, &filtered)
	if len(filtered.Saves) != 1 {
		t.Fatalf("filtered %+v", filtered)
	}

	// removed: 204, then 404 (L-9.1-3)
	if r := k.as("et_lea", "DELETE", "/saves/"+saveTitle+"/"+secondDoc.SaveID, nil); r.StatusCode != 204 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+secondDoc.SaveID, nil).problem(t, 404, "not_found")
	k.as("et_lea", "DELETE", "/saves/"+saveTitle+"/"+secondDoc.SaveID, nil).problem(t, 404, "not_found")
}

func TestSaveRefusals(t *testing.T) {
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: 1024}})
	data := zipOf(t, 10)
	for name, c := range map[string]struct {
		r      response
		status int
		code   string
	}{
		"no platform": {k.do("POST", "/api/lantern/v1/saves/"+saveTitle, data, "Authorization", "Bearer et_lea", "Content-Digest", digestOf(t, data)), 400, "bad_request"},
		"no digest":   {k.as("et_lea", "POST", "/saves/"+saveTitle, data), 400, "bad_request"},
		"bad digest":  {k.as("et_lea", "POST", "/saves/"+saveTitle, data, "Content-Digest", "md5=:AAAA:"), 400, "bad_request"},
		"wrong digest": {k.as("et_lea", "POST", "/saves/"+saveTitle, data,
			"Content-Digest", digestOf(t, append(bytes.Clone(data), 1))), 422, "digest_mismatch"},
		"not a zip":    {k.post("et_lea", saveTitle, []byte("plain text, not an archive")), 400, "bad_request"},
		"too large":    {k.post("et_lea", saveTitle, append(bytes.Clone(data), make([]byte, 2000)...)), 413, "too_large"},
		"bad title id": {k.post("et_lea", "not-a-switch-title", data), 400, "bad_request"},
		"bad kind":     {k.post("et_lea", saveTitle, data, "Lantern-Save-Kind", "everything"), 400, "bad_request"},
		"bad slot":     {k.post("et_lea", saveTitle, data, "Lantern-Save-Slot", "a b"), 400, "bad_request"},
		"bad version":  {k.post("et_lea", saveTitle, data, "Lantern-Game-Version", "v1"), 400, "bad_request"},
		"bad profile":  {k.post("et_lea", saveTitle, data, "Lantern-Profile", "%FF"), 400, "bad_request"},
		"web":          {k.as("et_lea", "POST", "/saves/"+saveTitle, data, "Lantern-Platform", "web", "Content-Digest", digestOf(t, data)), 400, "bad_request"},
		"no scope":     {k.post("et_kim", saveTitle, data), 403, "forbidden"},
		"no token":     {k.do("POST", "/api/lantern/v1/saves/"+saveTitle, data, "Lantern-Platform", "switch"), 401, "unauthorized"},
		"an encrypted backup to a server that keeps none": {k.post("et_lea", saveTitle, data,
			"Lantern-Save-Encryption", "lantern-save-e2e-1; key_id=0a1b2c3d4e5f6071"), 400, "bad_request"},
	} {
		t.Run(name, func(t *testing.T) { c.r.problem(t, c.status, c.code) })
	}
	var saves lantern.Saves
	k.as("et_lea", "GET", "/saves", nil).json(t, &saves)
	if len(saves.Saves) != 0 {
		t.Fatalf("a refused backup was kept: %+v", saves)
	}
	// a server that keeps saves says so, and nothing else offers them
	var hello lantern.Handshake
	k.get("/", "Authorization", "Bearer et_lea").json(t, &hello)
	if hello.Features["saves"] == 0 || hello.Features["requests"] == 0 || hello.Features["admin"] == 0 || hello.Features["encrypted_saves"] != 0 ||
		*hello.Limits.SaveBody != 1024 || *hello.Limits.SaveSize != 1<<30 || *hello.Limits.SavesKeptPerTitle != 10 {
		t.Fatalf("features %v limits %+v", hello.Features, hello.Limits)
	}
	var narrow lantern.Handshake
	k.get("/", "Authorization", "Bearer et_kim").json(t, &narrow)
	if narrow.Features["saves"] != 0 || narrow.Features["requests"] != 0 || narrow.Features["admin"] != 0 {
		t.Fatalf("a token without the scope is offered %v", narrow.Features)
	}
}

func TestSaveUploads(t *testing.T) {
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: 1024, Size: 4096, Chunk: 100, Upload: time.Hour}})
	data := zipOf(t, 150)
	open := func(token string, d map[string]any) response {
		return k.json(token, "POST", "/saves/"+saveTitle+"/uploads", d)
	}
	started := open("et_lea", map[string]any{"schema": 1, "size": len(data), "sha256": lantern.SHA256Hex(data), "kind": "account", "profile": "Lea"})
	if started.StatusCode != 201 {
		t.Fatalf("%d %s", started.StatusCode, started.body)
	}
	started.valid(t, "upload")
	var up lantern.Upload
	started.json(t, &up)
	if up.ChunkSize != 100 || up.Offset != 0 || !strings.HasPrefix(up.Upload, "/api/lantern/v1/uploads/") || started.Header.Get("Location") != up.Upload {
		t.Fatalf("upload %+v", up)
	}
	patch := func(token string, offset int, chunk []byte, headers ...string) response {
		return k.as(token, "PATCH", strings.TrimPrefix(up.Upload, "/api/lantern/v1"), chunk,
			append([]string{"Content-Type", "application/offset+octet-stream", "Upload-Offset", strconv.Itoa(offset)}, headers...)...)
	}
	head := func(token string) response {
		return k.as(token, "HEAD", strings.TrimPrefix(up.Upload, "/api/lantern/v1"), nil)
	}

	// only its account sees it
	head("et_sam").problem(t, 404, "not_found")
	patch("et_sam", 0, data[:100]).problem(t, 404, "not_found")

	if r := patch("et_lea", 0, data[:100], "Content-Digest", digestOf(t, data[:100])); r.StatusCode != 204 || r.Header.Get("Upload-Offset") != "100" {
		t.Fatalf("a first chunk: %d %s %v", r.StatusCode, r.body, r.Header)
	}
	h := head("et_lea")
	if h.StatusCode != 204 || h.Header.Get("Upload-Offset") != "100" || h.Header.Get("Upload-Length") != strconv.Itoa(len(data)) || h.Header.Get("Lantern-Chunk-Size") != "100" {
		t.Fatalf("HEAD: %d %v", h.StatusCode, h.Header)
	}
	if r := patch("et_lea", 0, data[:100]); r.StatusCode != 409 || r.Header.Get("Upload-Offset") != "100" {
		t.Fatalf("an offset that is not the server's: %d %v", r.StatusCode, r.Header)
	}
	patch("et_lea", 100, data[100:], "Content-Digest", digestOf(t, []byte("another chunk"))).problem(t, 422, "digest_mismatch")
	patch("et_lea", 100, append(bytes.Clone(data[100:]), make([]byte, 100)...)).problem(t, 413, "too_large")
	patch("et_lea", 100, data[100:], "Content-Type", "application/octet-stream").problem(t, 400, "bad_request")
	end := patch("et_lea", 100, data[100:])
	if end.StatusCode != 201 {
		t.Fatalf("the last chunk: %d %s", end.StatusCode, end.body)
	}
	end.valid(t, "save")
	var made lantern.Save
	end.json(t, &made)
	if made.SHA256 != lantern.SHA256Hex(data) || made.Size != int64(len(data)) || *made.Profile != "Lea" || end.Header.Get("Upload-Offset") != strconv.Itoa(len(data)) {
		t.Fatalf("the backup %+v", made)
	}
	back := k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil)
	if !bytes.Equal(back.body, data) {
		t.Fatal("not the bytes sent")
	}
	head("et_lea").problem(t, 404, "not_found") // the upload is gone

	// a digest that is not the archive's: 422, and the upload is discarded
	wrong := open("et_lea", map[string]any{"schema": 1, "size": len(data), "sha256": lantern.SHA256Hex([]byte("another")), "kind": "account"})
	wrong.json(t, &up)
	patch("et_lea", 0, data[:100])
	patch("et_lea", 100, data[100:]).problem(t, 422, "digest_mismatch")
	head("et_lea").problem(t, 404, "not_found")

	// not a zip, though its digest is right
	text := []byte(strings.Repeat("not a zip ", 5))
	open("et_lea", map[string]any{"schema": 1, "size": len(text), "sha256": lantern.SHA256Hex(text)}).json(t, &up)
	patch("et_lea", 0, text).problem(t, 400, "bad_request")
	head("et_lea").problem(t, 404, "not_found")

	// beyond the upload's size
	open("et_lea", map[string]any{"schema": 1, "size": 10, "sha256": lantern.SHA256Hex(data[:10])}).json(t, &up)
	patch("et_lea", 0, data[:20]).problem(t, 400, "bad_request")

	// abandoned: 204, then gone; an upload not finished in time is gone too
	if r := k.as("et_lea", "DELETE", strings.TrimPrefix(up.Upload, "/api/lantern/v1"), nil); r.StatusCode != 204 {
		t.Fatalf("abandon: %d", r.StatusCode)
	}
	head("et_lea").problem(t, 404, "not_found")
	open("et_lea", map[string]any{"schema": 1, "size": len(data), "sha256": lantern.SHA256Hex(data)}).json(t, &up)
	k.clk.advance(2 * time.Hour)
	head("et_lea").problem(t, 404, "not_found")

	// refusals of an opening
	open("et_lea", map[string]any{"schema": 1, "size": 5000, "sha256": lantern.SHA256Hex(data)}).problem(t, 413, "too_large")
	open("et_lea", map[string]any{"schema": 1, "size": 10, "sha256": "ABC"}).problem(t, 400, "bad_request")
	open("et_lea", map[string]any{"schema": 1, "size": -1, "sha256": lantern.SHA256Hex(data)}).problem(t, 400, "bad_request")
	open("et_lea", map[string]any{"schema": 1, "size": 10, "sha256": lantern.SHA256Hex(data), "kind": "everything"}).problem(t, 400, "bad_request")
	open("et_lea", map[string]any{"schema": 1, "size": 10, "sha256": lantern.SHA256Hex(data), "encryption": map[string]string{"scheme": lantern.SaveScheme, "key_id": "0a1b2c3d4e5f6071"}}).
		problem(t, 400, "bad_request")
	open("et_lea", map[string]any{"schema": 2, "size": 10, "sha256": lantern.SHA256Hex(data)}).problem(t, 422, "unsupported_schema")
	k.do("POST", "/api/lantern/v1/saves/"+saveTitle+"/uploads", []byte(`{"schema":1}`), "Authorization", "Bearer et_lea", "Content-Type", "application/json").
		problem(t, 400, "bad_request") // no platform
}

// An encrypted backup is kept as it comes (SPEC.md § 9.4): the server reads its header's magic and key id, nothing more.
func TestEncryptedSaves(t *testing.T) {
	k := newKeep(t, server.Options{EncryptedSaves: true})
	key, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	archive := zipOf(t, 5000)
	sealed, err := lantern.EncryptBytes(key, archive)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := key.Encryption()
	if err != nil {
		t.Fatal(err)
	}
	header := lantern.SaveScheme + "; key_id=" + enc.KeyID

	r := k.post("et_lea", saveTitle, sealed, "Lantern-Save-Encryption", header)
	if r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "save")
	var made lantern.Save
	r.json(t, &made)
	if made.Encryption == nil || made.Encryption.Scheme != enc.Scheme || made.Encryption.KeyID != enc.KeyID || made.SHA256 != lantern.SHA256Hex(sealed) {
		t.Fatalf("the backup %+v", made)
	}
	back := k.as("et_lea", "GET", "/saves/"+saveTitle+"/"+made.SaveID, nil)
	if !bytes.Equal(back.body, sealed) || back.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("kept as it came: %d %q", back.StatusCode, back.Header.Get("Content-Type"))
	}
	if plain, err := lantern.DecryptBytes(key, back.body); err != nil || !bytes.Equal(plain, archive) {
		t.Fatalf("it does not decrypt: %v", err)
	}

	// by an upload, too
	up := k.json("et_lea", "POST", "/saves/"+saveTitle+"/uploads", map[string]any{"schema": 1, "size": len(sealed), "sha256": lantern.SHA256Hex(sealed), "encryption": enc})
	if up.StatusCode != 201 {
		t.Fatalf("%d %s", up.StatusCode, up.body)
	}
	var session lantern.Upload
	up.json(t, &session)
	end := k.as("et_lea", "PATCH", strings.TrimPrefix(session.Upload, "/api/lantern/v1"), sealed, "Content-Type", "application/offset+octet-stream", "Upload-Offset", "0")
	if end.StatusCode != 201 {
		t.Fatalf("%d %s", end.StatusCode, end.body)
	}
	var list lantern.Saves
	k.as("et_lea", "GET", "/saves?title_id="+saveTitle, nil).json(t, &list)
	if len(list.Saves) != 2 || list.Saves[0].Encryption == nil || list.Saves[1].Encryption == nil {
		t.Fatalf("listed with their encryption: %+v", list)
	}

	// what is not as it says
	other, err := lantern.GenerateSaveKey()
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := other.KeyID()
	k.post("et_lea", saveTitle, sealed, "Lantern-Save-Encryption", lantern.SaveScheme+"; key_id="+otherID).problem(t, 400, "bad_request")
	k.post("et_lea", saveTitle, archive, "Lantern-Save-Encryption", header).problem(t, 400, "bad_request") // a zip in the clear
	k.post("et_lea", saveTitle, sealed, "Lantern-Save-Encryption", "another-scheme; key_id="+enc.KeyID).problem(t, 400, "bad_request")
	k.post("et_lea", saveTitle, sealed, "Lantern-Save-Encryption", lantern.SaveScheme+"; key_id=ABC").problem(t, 400, "bad_request")
	k.post("et_lea", saveTitle, sealed).problem(t, 400, "bad_request") // an encrypted backup sent as an archive

	var hello lantern.Handshake
	k.get("/", "Authorization", "Bearer et_lea").json(t, &hello)
	if hello.Features["encrypted_saves"] == 0 {
		t.Fatalf("features %v", hello.Features)
	}
}

// A signed request carries its body: a save bigger than a document is read for its signature all the same.
func TestSignedSaves(t *testing.T) {
	f, accounts, clk := private(t, server.Options{Saves: server.NewMemorySaves(), SaveLimits: server.SaveLimits{Body: 3 << 20, Chunk: 2 << 20}})
	token, key := paired(t, f, clk, "library", "saves")
	_ = accounts
	data := zipOf(t, 2<<20) // a zip of repeated bytes: stored, not compressed, so large
	data = append(data, bytes.Repeat([]byte{1}, 0)...)
	headers := func(extra ...string) []string { return append([]string{"Lantern-Platform", "switch"}, extra...) }
	_ = headers
	path := "/api/lantern/v1/saves/" + saveTitle
	h := httpHeader(token, "Content-Type", "application/zip", "Content-Digest", digestOf(t, data), "Lantern-Platform", "switch")
	if err := lantern.SignRequest(key, "POST", f.ts.URL+path, h, data, lantern.SignOptions{Created: clk.now().Unix()}); err != nil {
		t.Fatal(err)
	}
	r := f.do("POST", path, data, flatten(h)...)
	if r.StatusCode != 201 {
		t.Fatalf("a signed save of %d bytes: %d %.200s", len(data), r.StatusCode, r.body)
	}
	// a body above what the route takes is refused whole
	big := bytes.Repeat([]byte{1}, 4<<20)
	h = httpHeader(token, "Content-Type", "application/zip", "Content-Digest", digestOf(t, big), "Lantern-Platform", "switch")
	if err := lantern.SignRequest(key, "POST", f.ts.URL+path, h, big, lantern.SignOptions{Created: clk.now().Unix()}); err != nil {
		t.Fatal(err)
	}
	f.do("POST", path, big, flatten(h)...).problem(t, 413, "too_large")
}

func TestRequests(t *testing.T) {
	k := newKeep(t, server.Options{})
	const title = "0100FFFF00010000"
	body := map[string]any{"schema": 1, "platform": "switch", "title_id": title}
	made := k.json("et_sam", "POST", "/requests", body)
	if made.StatusCode != 201 {
		t.Fatalf("%d %s", made.StatusCode, made.body)
	}
	made.valid(t, "request")
	var first lantern.TitleRequest
	made.json(t, &first)
	if first.Status != "open" || first.Platform != "switch" || first.TitleID != title || first.User != nil {
		t.Fatalf("request %+v", first)
	}
	again := k.json("et_sam", "POST", "/requests", body)
	var same lantern.TitleRequest
	again.json(t, &same)
	if again.StatusCode != 200 || same.ID != first.ID {
		t.Fatalf("asked again: %d %+v", again.StatusCode, same)
	}
	// the platform defaults to the client's
	noPlatform := k.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": "0100FFFF00020000"})
	if noPlatform.StatusCode != 201 {
		t.Fatalf("%d %s", noPlatform.StatusCode, noPlatform.body)
	}
	k.do("POST", "/api/lantern/v1/requests", []byte(`{"schema":1,"title_id":"0100FFFF00030000"}`), "Authorization", "Bearer et_sam",
		"Content-Type", "application/json").problem(t, 400, "bad_request")
	k.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": "x"}).problem(t, 400, "bad_request")
	k.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "nowhere!", "title_id": title}).problem(t, 400, "bad_request")

	var mine lantern.TitleRequests
	list := k.as("et_sam", "GET", "/requests", nil)
	list.valid(t, "requests")
	list.json(t, &mine)
	if len(mine.Requests) != 2 || mine.Requests[0].TitleID != "0100FFFF00020000" {
		t.Fatalf("newest first: %+v", mine)
	}
	var theirs lantern.TitleRequests
	k.as("et_lea", "GET", "/requests", nil).json(t, &theirs)
	if len(theirs.Requests) != 0 {
		t.Fatalf("lea sees sam's: %+v", theirs)
	}
	var android lantern.TitleRequests
	k.as("et_sam", "GET", "/requests", nil, "Lantern-Platform", "android").json(t, &android)
	if len(android.Requests) != 0 {
		t.Fatalf("another platform: %+v", android)
	}
	k.as("et_kim", "GET", "/requests", nil).problem(t, 403, "forbidden")

	// the title arrives in the library: done (SPEC.md § 11)
	if _, err := k.lib.AddAppBytes(lantern.App{Platform: "switch", TitleID: title, AppID: title, Type: "base", Name: ptr("Arrived"), Format: "nsp"}, []byte("game")); err != nil {
		t.Fatal(err)
	}
	k.as("et_sam", "GET", "/requests", nil).json(t, &mine)
	byTitle := map[string]lantern.TitleRequest{}
	for _, r := range mine.Requests {
		byTitle[r.TitleID] = r
	}
	if byTitle[title].Status != "done" || byTitle["0100FFFF00020000"].Status != "open" {
		t.Fatalf("the title arrived: %+v", mine)
	}
	// done is final: asking again makes a new request
	if r := k.json("et_sam", "POST", "/requests", body); r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}

	// withdrawn: 204, then 404; another account's, 404
	id := byTitle["0100FFFF00020000"].ID
	k.as("et_lea", "DELETE", "/requests/"+id, nil).problem(t, 404, "not_found")
	if r := k.as("et_sam", "DELETE", "/requests/"+id, nil); r.StatusCode != 204 {
		t.Fatalf("withdraw: %d", r.StatusCode)
	}
	k.as("et_sam", "DELETE", "/requests/"+id, nil).problem(t, 404, "not_found")
}

func TestAdminRequests(t *testing.T) {
	k := newKeep(t, server.Options{})
	ask := func(token, title string) lantern.TitleRequest {
		var q lantern.TitleRequest
		k.json(token, "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": title}).json(t, &q)
		return q
	}
	a := ask("et_sam", "0100FFFF00010000")
	k.clk.advance(time.Second)
	b := ask("et_lea", "0100FFFF00020000")
	k.clk.advance(time.Second)
	c := ask("et_sam", "0100FFFF00030000")

	list := k.as("et_lea", "GET", "/admin/requests", nil)
	list.valid(t, "admin-requests")
	var all lantern.AdminRequests
	list.json(t, &all)
	if len(all.Items) != 3 || *all.Total != 3 || all.Items[0].ID != c.ID || *all.Items[0].User != "sam" || *all.Items[1].User != "lea" {
		t.Fatalf("every account's, newest first, with its user: %+v", all)
	}
	var filtered lantern.AdminRequests
	k.as("et_lea", "GET", "/admin/requests?user=sam&status=open", nil).json(t, &filtered)
	if len(filtered.Items) != 2 {
		t.Fatalf("filtered: %+v", filtered)
	}
	k.as("et_lea", "GET", "/admin/requests?status=maybe", nil).problem(t, 400, "bad_request")
	var paged lantern.AdminRequests
	k.as("et_lea", "GET", "/admin/requests?page_size=2", nil).json(t, &paged)
	if len(paged.Items) != 2 || paged.Next == nil {
		t.Fatalf("a page: %+v", paged)
	}
	var rest lantern.AdminRequests
	k.as("et_lea", "GET", "/admin/requests?page_size=2&cursor="+url.QueryEscape(*paged.Next), nil).json(t, &rest)
	if len(rest.Items) != 1 || rest.Items[0].ID != a.ID || rest.Next != nil {
		t.Fatalf("the rest: %+v", rest)
	}

	decide := func(token, id string, d map[string]any) response {
		d["schema"] = 1
		return k.json(token, "POST", "/admin/requests/"+id, d)
	}
	decide("et_lea", a.ID, map[string]any{"decision": "maybe"}).problem(t, 400, "bad_request")
	decide("et_lea", a.ID, map[string]any{"decision": "done", "reason": "no"}).problem(t, 400, "bad_request")
	decide("et_lea", a.ID, map[string]any{"decision": "decline", "reason": ""}).problem(t, 400, "bad_request")
	decide("et_lea", a.ID, map[string]any{"decision": "decline", "reason": strings.Repeat("x", 513)}).problem(t, 400, "bad_request")
	decide("et_lea", "r_unknown", map[string]any{"decision": "done"}).problem(t, 404, "not_found")
	declined := decide("et_lea", a.ID, map[string]any{"decision": "decline", "reason": "Only the games this household owns."})
	if declined.StatusCode != 200 {
		t.Fatalf("%d %s", declined.StatusCode, declined.body)
	}
	declined.valid(t, "request")
	var got lantern.TitleRequest
	declined.json(t, &got)
	if got.Status != "declined" || *got.Reason != "Only the games this household owns." || got.Updated == nil || *got.User != "sam" {
		t.Fatalf("declined: %+v", got)
	}
	var sams lantern.TitleRequests
	k.as("et_sam", "GET", "/requests", nil).json(t, &sams)
	var seen lantern.TitleRequest
	for _, q := range sams.Requests {
		if q.ID == a.ID {
			seen = q
		}
	}
	if seen.Status != "declined" || seen.Reason == nil || *seen.Reason != "Only the games this household owns." || seen.User != nil {
		t.Fatalf("the requester reads %+v", seen)
	}
	decide("et_lea", a.ID, map[string]any{"decision": "done"}).problem(t, 409, "conflict") // final
	done := decide("et_lea", b.ID, map[string]any{"decision": "done"})
	var d lantern.TitleRequest
	done.json(t, &d)
	if done.StatusCode != 200 || d.Status != "done" || d.Reason != nil {
		t.Fatalf("done: %d %+v", done.StatusCode, d)
	}
	decide("et_sam", c.ID, map[string]any{"decision": "done"}).problem(t, 403, "forbidden")
}

func TestAdminAccounts(t *testing.T) {
	k := newKeep(t, server.Options{})
	list := k.as("et_lea", "GET", "/admin/users", nil)
	list.valid(t, "admin-users")
	var users lantern.AdminUsers
	list.json(t, &users)
	if len(users.Items) != 3 || users.Items[0].Name != "kim" || *users.Items[2].Devices != 1 || users.Items[1].State != "active" {
		t.Fatalf("users %+v", users)
	}
	for _, token := range []string{"et_sam", "et_kim"} {
		for _, p := range []string{"/admin/users", "/admin/devices", "/admin/pairings", "/admin/invitations", "/admin/requests"} {
			k.as(token, "GET", p, nil).problem(t, 403, "forbidden") // L-5.7-1
		}
	}
	k.do("GET", "/api/lantern/v1/admin/users", nil).problem(t, 401, "unauthorized")

	made := k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "ann", "scopes": []string{"saves", "library"}})
	if made.StatusCode != 201 {
		t.Fatalf("%d %s", made.StatusCode, made.body)
	}
	made.valid(t, "admin-user")
	var ann lantern.AdminUser
	made.json(t, &ann)
	if ann.State != "active" || strings.Join(ann.Scopes, ",") != "library,saves" || *ann.Devices != 0 {
		t.Fatalf("ann %+v", ann)
	}
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "ann", "scopes": []string{}}).problem(t, 409, "conflict")
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "a b", "scopes": []string{}}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "bob", "scopes": []string{"everything"}}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "bob", "scopes": []string{"saves", "saves"}}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "bob", "scopes": []string{}, "password": "secret"}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "bob", "scopes": []string{}, "state": "gone"}).problem(t, 400, "bad_request")

	patched := k.json("et_lea", "PATCH", "/admin/users/ann", map[string]any{"schema": 1, "state": "frozen", "scopes": []string{"library"}})
	var ann2 lantern.AdminUser
	patched.json(t, &ann2)
	if patched.StatusCode != 200 || ann2.State != "frozen" || strings.Join(ann2.Scopes, ",") != "library" {
		t.Fatalf("patched %d %+v", patched.StatusCode, ann2)
	}
	k.json("et_lea", "PATCH", "/admin/users/ann", map[string]any{"schema": 1}).problem(t, 400, "bad_request")
	k.json("et_lea", "PATCH", "/admin/users/ann", map[string]any{"schema": 1, "state": "gone"}).problem(t, 400, "bad_request")
	k.json("et_lea", "PATCH", "/admin/users/nobody", map[string]any{"schema": 1, "state": "frozen"}).problem(t, 404, "not_found")

	// a frozen account loses its access at once, on its next request (L-5.7-3)
	if r := k.as("et_sam", "GET", "/saves", nil); r.StatusCode != 200 {
		t.Fatal(r.StatusCode)
	}
	k.json("et_lea", "PATCH", "/admin/users/sam", map[string]any{"schema": 1, "state": "frozen"})
	k.as("et_sam", "GET", "/saves", nil).problem(t, 403, "account_frozen")
	k.json("et_lea", "PATCH", "/admin/users/sam", map[string]any{"schema": 1, "state": "active", "scopes": []string{"library"}})
	k.as("et_sam", "GET", "/saves", nil).problem(t, 403, "forbidden") // a token never holds a scope its account lost
}

func TestAdminDevicesAndPairings(t *testing.T) {
	f, _, clk := private(t, server.Options{})
	_ = clk
	k := newKeep(t, server.Options{})
	devices := k.as("et_lea", "GET", "/admin/devices?user=sam", nil)
	devices.valid(t, "admin-devices")
	if strings.Contains(string(devices.body), "token") || strings.Contains(string(devices.body), "et_sam") {
		t.Fatalf("a device document shows its token: %s", devices.body)
	}
	var page lantern.AdminDevices
	devices.json(t, &page)
	if len(page.Items) != 1 || page.Items[0].User != "sam" || page.Items[0].Bound {
		t.Fatalf("devices %+v", page)
	}
	k.as("et_lea", "GET", "/admin/devices?user=a%20b", nil).problem(t, 400, "bad_request")

	// the device's token stops at once
	if r := k.as("et_lea", "DELETE", "/admin/devices/"+page.Items[0].ID, nil); r.StatusCode != 204 {
		t.Fatalf("revoke %d", r.StatusCode)
	}
	k.as("et_sam", "GET", "/saves", nil).problem(t, 401, "unauthorized")
	k.as("et_lea", "DELETE", "/admin/devices/"+page.Items[0].ID, nil).problem(t, 404, "not_found")

	// a pairing waits: its code and its key's short fingerprint are listed; approving grants what it asked for that the account holds
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	start := func(scopes ...string) lantern.PairingCode {
		body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Kim's Switch", "scopes": scopes, "key": key.Document()})
		r := k.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
		if r.StatusCode != 200 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
		var code lantern.PairingCode
		r.json(t, &code)
		return code
	}
	code := start("library", "saves", "admin")
	waiting := k.as("et_lea", "GET", "/admin/pairings", nil)
	waiting.valid(t, "admin-pairings")
	var pairings lantern.AdminPairings
	waiting.json(t, &pairings)
	if len(pairings.Items) != 1 || pairings.Items[0].Code != code.Code || *pairings.Items[0].Key != key.Fingerprint() || strings.Contains(string(waiting.body), "poll") {
		t.Fatalf("pairings %+v", pairings)
	}
	id := pairings.Items[0].ID
	k.json("et_lea", "POST", "/admin/pairings/"+id, map[string]any{"schema": 1, "decision": "maybe"}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/pairings/"+id, map[string]any{"schema": 1, "decision": "approve", "user": "nobody"}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/pairings/"+id, map[string]any{"schema": 1, "decision": "approve", "user": "kim", "rating_cap": map[string]any{"age": 12, "system": "PEGI"}}).problem(t, 400, "bad_request")
	k.json("et_lea", "POST", "/admin/pairings/"+id, map[string]any{"schema": 1, "decision": "approve", "user": "kim", "scopes": []string{"library", "saves"}, "rating_cap": map[string]any{"age": 12}}).
		problemOrNoContent(t)
	k.json("et_lea", "POST", "/admin/pairings/"+id, map[string]any{"schema": 1, "decision": "approve", "user": "kim"}).problem(t, 404, "not_found")
	poll := f // the poll of a keyed pairing is signed by its key: through the server of k
	_ = poll
	signed := func(method, path string) response {
		h := httpHeader("", "Lantern-Platform", "switch")
		if err := lantern.SignRequest(key, method, k.ts.URL+path, h, nil, lantern.SignOptions{Created: k.clk.now().Unix()}); err != nil {
			t.Fatal(err)
		}
		return k.do(method, path, nil, flatten(h)...)
	}
	k.clk.advance(10 * time.Second)
	res := signed("GET", code.Poll)
	var token lantern.PairingToken
	res.json(t, &token)
	if res.StatusCode != 200 || strings.Join(token.Scopes, ",") != "library" || token.RatingCap == nil || *token.RatingCap.Age != 12 || !*token.Bound {
		t.Fatalf("the token %d %s", res.StatusCode, res.body)
	}
	// refused: the device's poll gives 410
	second := start("library")
	var again lantern.AdminPairings
	k.as("et_lea", "GET", "/admin/pairings", nil).json(t, &again)
	if r := k.json("et_lea", "POST", "/admin/pairings/"+again.Items[0].ID, map[string]any{"schema": 1, "decision": "refuse"}); r.StatusCode != 204 {
		t.Fatalf("refuse %d", r.StatusCode)
	}
	k.clk.advance(10 * time.Second)
	signed("GET", second.Poll).problem(t, 410, "gone")
	k.json("et_lea", "POST", "/admin/pairings/"+again.Items[0].ID, map[string]any{"schema": 1, "decision": "refuse"}).problem(t, 404, "not_found")
}

func (r response) problemOrNoContent(t *testing.T) {
	t.Helper()
	if r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
}

func TestInvitations(t *testing.T) {
	k := newKeep(t, server.Options{})
	expires := func(d time.Duration) string { return k.clk.now().Add(d).Format("2006-01-02T15:04:05Z") }
	create := func(d map[string]any) response {
		d["schema"] = 1
		return k.json("et_lea", "POST", "/admin/invitations", d)
	}
	base := func() map[string]any {
		return map[string]any{"user": "sam", "scopes": []string{"library", "saves"}, "expires": expires(time.Hour), "devices": 2, "note": "Sam's consoles", "rating_cap": map[string]any{"age": 12}}
	}
	for name, change := range map[string]map[string]any{
		"too many devices": {"devices": 101}, "no device": {"devices": 0}, "unknown user": {"user": "nobody"}, "no scope": {"scopes": []string{}},
		"a scope the account lacks": {"scopes": []string{"admin"}}, "past": {"expires": expires(-time.Hour)}, "too far": {"expires": expires(31 * 24 * time.Hour)},
		"not a time": {"expires": "tomorrow"}, "note": {"note": "a\nb"}, "cap": {"rating_cap": map[string]any{"system": "PEGI", "rating": "99"}},
	} {
		d := base()
		for k, v := range change {
			d[k] = v
		}
		t.Run(name, func(t *testing.T) { create(d).problem(t, 400, "bad_request") })
	}
	made := create(base())
	if made.StatusCode != 201 {
		t.Fatalf("%d %s", made.StatusCode, made.body)
	}
	made.valid(t, "invitation")
	var inv lantern.Invitation
	made.json(t, &inv)
	link, err := url.Parse(inv.Link)
	if err != nil || link.Path != "/pair" || link.Query().Get("invitation") != inv.Code || inv.Used != 0 || inv.Devices != 2 {
		t.Fatalf("invitation %+v", inv)
	}
	var listed lantern.Invitations
	k.as("et_lea", "GET", "/admin/invitations", nil).json(t, &listed)
	if len(listed.Items) != 1 || listed.Items[0].ID != inv.ID {
		t.Fatalf("listed %+v", listed)
	}

	redeem := func(code string, scopes ...string) response {
		key, _ := lantern.GenerateSigningKey()
		body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Sam's Switch", "scopes": scopes, "invitation": code, "key": key.Document()})
		return k.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	}
	typed := strings.ToLower(strings.ReplaceAll(inv.Code, "-", " "))
	first := redeem(typed, "library", "saves", "requests")
	if first.StatusCode != 200 {
		t.Fatalf("%d %s", first.StatusCode, first.body)
	}
	// the first poll gives the token, for the invitation's account, at most its scopes and its cap
	var code lantern.PairingCode
	first.json(t, &code)
	k.clk.advance(10 * time.Second)
	var devices lantern.AdminDevices
	k.as("et_lea", "GET", "/admin/devices?user=sam", nil).json(t, &devices)
	if len(devices.Items) != 1 { // not collected yet
		t.Fatalf("devices %+v", devices.Items)
	}

	// concurrent redemptions never exceed the invitation's devices (L-5.5-2)
	var wg sync.WaitGroup
	statuses := make(chan int, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- redeem(inv.Code, "library").StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	ok, gone := 0, 0
	for s := range statuses {
		switch s {
		case 200:
			ok++
		case 410, 429:
			gone++
		default:
			t.Fatalf("status %d", s)
		}
	}
	if ok != 1 {
		t.Fatalf("the invitation had a device left for %d of 8", ok)
	}
	k.as("et_lea", "GET", "/admin/invitations", nil).json(t, &listed)
	if len(listed.Items) != 0 {
		t.Fatalf("a used up invitation is listed: %+v", listed)
	}
	_ = gone

	// the unknown, and a revoked one, are 410
	redeem("ZZZZ-ZZZZ-ZZZZ-ZZZZ", "library").problem(t, 410, "gone")
	second := create(base())
	var inv2 lantern.Invitation
	second.json(t, &inv2)
	if r := k.as("et_lea", "DELETE", "/admin/invitations/"+inv2.ID, nil); r.StatusCode != 204 {
		t.Fatalf("revoke %d", r.StatusCode)
	}
	k.as("et_lea", "DELETE", "/admin/invitations/"+inv2.ID, nil).problem(t, 404, "not_found")
	redeem(inv2.Code, "library").problem(t, 410, "gone")
	// and an expired one
	third := create(base())
	var inv3 lantern.Invitation
	third.json(t, &inv3)
	k.clk.advance(2 * time.Hour)
	redeem(inv3.Code, "library").problem(t, 410, "gone")
}

func TestDeleteAccount(t *testing.T) {
	k := newKeep(t, server.Options{})
	data := zipOf(t, 50)
	if r := k.post("et_sam", saveTitle, data); r.StatusCode != 201 {
		t.Fatalf("%d", r.StatusCode)
	}
	k.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": "0100FFFF00010000"})
	expires := k.clk.now().Add(time.Hour).Format("2006-01-02T15:04:05Z")
	var inv lantern.Invitation
	k.json("et_lea", "POST", "/admin/invitations", map[string]any{"schema": 1, "user": "sam", "scopes": []string{"library"}, "expires": expires, "devices": 1}).json(t, &inv)

	k.as("et_lea", "DELETE", "/admin/users/sam", nil).problem(t, 400, "bad_request")
	k.as("et_lea", "DELETE", "/admin/users/sam?confirm=sa", nil).problem(t, 400, "bad_request")
	k.as("et_lea", "DELETE", "/admin/users/nobody?confirm=nobody", nil).problem(t, 404, "not_found")
	k.as("et_lea", "DELETE", "/admin/users/lea?confirm=lea", nil).problem(t, 409, "conflict")
	if r := k.as("et_lea", "DELETE", "/admin/users/sam?confirm=sam", nil); r.StatusCode != 204 {
		t.Fatalf("delete %d %s", r.StatusCode, r.body)
	}
	k.as("et_sam", "GET", "/saves", nil).problem(t, 401, "unauthorized")
	k.as("et_lea", "GET", "/admin/users", nil)
	k.as("et_lea", "DELETE", "/admin/users/sam?confirm=sam", nil).problem(t, 404, "not_found")
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "x", "scopes": []string{"library"}, "invitation": inv.Code})
	k.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").problem(t, 410, "gone")

	// an account made again with the name inherits nothing of it
	k.json("et_lea", "POST", "/admin/users", map[string]any{"schema": 1, "name": "sam", "scopes": []string{"saves", "requests"}})
	if _, err := k.accounts.AddToken("et_sam2", "sam", "Sam's new Switch", []string{"saves", "requests"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	var saves lantern.Saves
	k.as("et_sam2", "GET", "/saves", nil).json(t, &saves)
	var requests lantern.TitleRequests
	k.as("et_sam2", "GET", "/requests", nil).json(t, &requests)
	if len(saves.Saves) != 0 || len(requests.Requests) != 0 {
		t.Fatalf("it inherits %+v %+v", saves, requests)
	}
}

func TestOptionsOfSaves(t *testing.T) {
	lib := server.NewMemoryLibrary("/api/lantern")
	for name, opts := range map[string]server.Options{
		"saves without accounts":    {Saves: server.NewMemorySaves()},
		"requests without accounts": {Requests: server.NewMemoryRequests()},
		"encrypted without saves":   {Accounts: server.NewMemoryAccounts(), EncryptedSaves: true},
		"limits":                    {Accounts: server.NewMemoryAccounts(), Saves: server.NewMemorySaves(), SaveLimits: server.SaveLimits{Body: 10, Size: 5}},
	} {
		opts.UID, opts.Name = uid, "Test"
		if _, err := server.New(lib, opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// a server without them offers none of them, and a route of them is not found
	f := newFixture(t, server.Options{Accounts: server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"saves", "admin", "requests"}})})
	var hello lantern.Handshake
	f.get("/").json(t, &hello)
	if hello.Limits.SaveBody != nil || hello.Features["saves"] != 0 || hello.Features["requests"] != 0 || hello.Features["encrypted_saves"] != 0 {
		t.Fatalf("%v %+v", hello.Features, hello.Limits)
	}
}

// httpHeader is a header with an Authorization (when token is not empty) and the pairs given.
func httpHeader(token string, pairs ...string) http.Header {
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

// flatten is h as the pairs response helpers take.
func flatten(h http.Header) []string {
	var out []string
	for k, v := range h {
		out = append(out, k, v[0])
	}
	return out
}

// GO-2: a chunk sent slowly holds no lock the other routes of the saves wait for.
func TestSlowChunkDoesNotBlockTheSaves(t *testing.T) {
	k := newKeep(t, server.Options{SaveLimits: server.SaveLimits{Body: 1024, Size: 4096, Chunk: 100, Upload: time.Hour}})
	data := zipOf(t, 150)
	started := k.json("et_lea", "POST", "/saves/"+saveTitle+"/uploads", map[string]any{"schema": 1, "size": len(data), "sha256": lantern.SHA256Hex(data), "kind": "account"})
	var up lantern.Upload
	started.json(t, &up)
	conn, err := net.Dial("tcp", strings.TrimPrefix(k.ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// the headers say 100 bytes, 10 come: the server waits for the rest
	fmt.Fprintf(conn, "PATCH %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer et_lea\r\nContent-Type: application/offset+octet-stream\r\nUpload-Offset: 0\r\nContent-Length: 100\r\n\r\n", up.Upload)
	conn.Write(data[:10])
	time.Sleep(200 * time.Millisecond)
	done := make(chan response, 1)
	go func() { done <- k.as("et_sam", "GET", "/saves", nil) }()
	select {
	case r := <-done:
		if r.StatusCode != 200 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the saves wait for a chunk that is still coming")
	}
}
