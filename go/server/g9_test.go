// SPDX-License-Identifier: MIT

package server_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The families `events`, `peers`, `sync` and `deltas` (SPEC.md § 18 to § 20, § 22).

// watch is a server with accounts lea (every scope but the sync ones too), sam and kim (library only), their tokens
// et_lea, et_sam and et_kim, and every family of G9.
type watch struct {
	*keep
	lib   *server.MemoryLibrary
	store *server.MemorySync
}

func newWatch(t *testing.T, opts server.Options) *watch {
	t.Helper()
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	all := []string{"library", "saves", "requests", "admin", "sync.read", "sync.write"}
	accounts := server.NewMemoryAccounts(
		server.User{Name: "lea", Scopes: all},
		server.User{Name: "sam", Scopes: []string{"library", "saves", "requests", "sync.read", "sync.write"}},
		server.User{Name: "kim", Scopes: []string{"library"}})
	accounts.SetClock(clk.now)
	for _, d := range []struct {
		user   string
		scopes []string
	}{{"lea", all}, {"sam", []string{"library", "saves", "requests", "sync.read", "sync.write"}}, {"kim", []string{"library"}}} {
		if _, err := accounts.AddToken("et_"+d.user, d.user, d.user+"'s Switch", d.scopes, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	k := &keep{accounts: accounts, saves: server.NewMemorySaves(), requests: server.NewMemoryRequests()}
	opts.Accounts, opts.Now = accounts, clk.now
	opts.Saves, opts.Requests = k.saves, k.requests
	if opts.Events == nil {
		opts.Events = &server.EventOptions{Heartbeat: 5, Wait: 30}
	}
	opts.GrantKey = demo.GrantKey()
	store, _ := opts.Sync.(*server.MemorySync)
	if store == nil {
		store = server.NewMemorySync(0)
	}
	opts.Sync = store
	k.fixture = newFixtureOver(t, lib, opts)
	k.clk = clk
	t.Cleanup(k.s.Shutdown)
	return &watch{k, lib, store}
}

// block is what a stream gave between two empty lines.
type block struct {
	id, event, data, retry string
	comment                bool
}

type stream struct {
	t      *testing.T
	res    *http.Response
	blocks chan block
}

// open opens a stream; the status and the headers are those of the answer.
func (w *watch) open(token, path string, headers ...string) (*stream, *http.Response) {
	w.t.Helper()
	req, err := http.NewRequest("GET", w.ts.URL+"/api/lantern/v1"+path, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	if res.StatusCode != 200 {
		return nil, res
	}
	s := &stream{t: w.t, res: res, blocks: make(chan block, 64)}
	go func() {
		defer close(s.blocks)
		in := bufio.NewReader(res.Body)
		var b block
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				if b != (block{}) {
					s.blocks <- b
				}
				b = block{}
			case strings.HasPrefix(line, ":"):
				s.blocks <- block{comment: true}
			default:
				name, value, _ := strings.Cut(line, ": ")
				switch name {
				case "id":
					b.id = value
				case "event":
					b.event = value
				case "data":
					b.data = value
				case "retry":
					b.retry = value
				}
			}
		}
	}()
	w.t.Cleanup(func() { res.Body.Close() })
	return s, res
}

// next is the next block, within a few seconds; ok is false when the stream ended.
func (s *stream) next(within time.Duration) (block, bool) {
	s.t.Helper()
	select {
	case b, ok := <-s.blocks:
		return b, ok
	case <-time.After(within):
		s.t.Fatalf("nothing on the stream in %s", within)
		return block{}, false
	}
}

// until reads blocks up to the first of that event, skipping comments and other events.
func (s *stream) until(event string) block {
	s.t.Helper()
	for {
		b, ok := s.next(5 * time.Second)
		if !ok {
			s.t.Fatalf("the stream ended before %s", event)
		}
		if b.event == event {
			return b
		}
	}
}

func (s *stream) ended(within time.Duration) bool {
	s.t.Helper()
	deadline := time.After(within)
	for {
		select {
		case _, ok := <-s.blocks:
			if !ok {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

func (w *watch) ready(token, path string, headers ...string) (*stream, string) {
	w.t.Helper()
	s, res := w.open(token, path, headers...)
	if s == nil {
		w.t.Fatalf("the stream: %d", res.StatusCode)
	}
	first, _ := s.next(3 * time.Second)
	if first.retry == "" {
		w.t.Fatalf("a stream begins with retry: %+v", first)
	}
	ready, _ := s.next(3 * time.Second)
	if ready.event != "ready" || ready.id == "" {
		w.t.Fatalf("then ready, with its id: %+v", ready)
	}
	return s, ready.id
}

func TestEventsStream(t *testing.T) {
	w := newWatch(t, server.Options{})
	s, res := w.open("et_lea", "/events")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") || res.Header.Get("Cache-Control") != "no-store" ||
		res.Header.Get("Content-Encoding") != "" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	b, _ := s.next(3 * time.Second)
	if b.retry != "5000" {
		t.Errorf("retry: %+v", b)
	}
	ready, _ := s.next(3 * time.Second)
	if ready.event != "ready" || ready.data != `{"schema":1}` || ready.id == "" {
		t.Fatalf("ready: %+v", ready)
	}
	// its id is a token of changes, which also resumes the stream
	if r := w.as("et_lea", "GET", "/changes?since="+url.QueryEscape(ready.id), nil); r.StatusCode != 200 {
		t.Errorf("changes?since=<ready>: %d %s", r.StatusCode, r.body)
	}
	// a request made is an event, with the token that resumes after it
	if r := w.json("et_lea", "POST", "/requests", map[string]any{"schema": 1, "title_id": "0100ABCD00010000"}); r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	got := s.until("request")
	var data map[string]any
	if err := json.Unmarshal([]byte(got.data), &data); err != nil || data["status"] != "open" || data["platform"] != "switch" ||
		data["title_id"] != "0100ABCD00010000" || data["schema"] != float64(1) || data["user"] != "lea" {
		t.Errorf("%s %v", got.data, err)
	}
	if r := w.as("et_lea", "GET", "/changes?since="+url.QueryEscape(got.id), nil); r.StatusCode != 200 {
		t.Errorf("changes?since=<event>: %d %s", r.StatusCode, r.body)
	}
	// a heartbeat arrives within limits.heartbeat
	beat, _ := s.next(7 * time.Second)
	if !beat.comment {
		t.Errorf("a comment line: %+v", beat)
	}
}

func TestEventsResumeAndLongPoll(t *testing.T) {
	w := newWatch(t, server.Options{})
	_, start := w.ready("et_sam", "/events")
	for i := 0; i < 2; i++ {
		w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": []string{"0100ABCD00010000", "0100ABCD00020000"}[i]})
	}
	// resumed, the stream gives what came after the token, ready first with that token
	again, id := w.ready("et_sam", "/events", "Last-Event-ID", start)
	if id != start {
		t.Errorf("ready's id %s, not %s", id, start)
	}
	if first := again.until("request"); !strings.Contains(first.data, "0100ABCD00010000") {
		t.Errorf("%+v", first)
	}
	if second := again.until("request"); !strings.Contains(second.data, "0100ABCD00020000") {
		t.Errorf("%+v", second)
	}
	// the long poll lists the same, in order, with the document of changes and a token to ask again with
	r := w.as("et_sam", "GET", "/changes?wait=1&since="+url.QueryEscape(start), nil)
	if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "changes")
	var doc struct {
		Since  string `json:"since"`
		Events []struct {
			ID, Event string
			Data      map[string]any
		} `json:"events"`
	}
	r.json(t, &doc)
	if len(doc.Events) != 2 || doc.Events[0].Event != "request" || doc.Events[0].Data["title_id"] != "0100ABCD00010000" {
		t.Fatalf("%+v", doc)
	}
	// after the last, nothing: the wait ends with an empty list
	t0 := time.Now()
	r = w.as("et_sam", "GET", "/changes?wait=1&since="+url.QueryEscape(doc.Since), nil)
	if took := time.Since(t0); took < 900*time.Millisecond || took > 4*time.Second {
		t.Errorf("a wait of 1 s took %s", took)
	}
	r.valid(t, "changes")
	if !strings.Contains(string(r.body), `"events":[]`) {
		t.Errorf("%s", r.body)
	}
	// and an event that comes during the wait ends it at once
	done := make(chan response, 1)
	go func() { done <- w.as("et_sam", "GET", "/changes?wait=20&since="+url.QueryEscape(doc.Since), nil) }()
	time.Sleep(300 * time.Millisecond)
	w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": "0100ABCD00030000"})
	select {
	case r := <-done:
		if !strings.Contains(string(r.body), "0100ABCD00030000") {
			t.Errorf("%s", r.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the long poll did not end with the event")
	}
	// wait without since, or that is not an integer, is 400
	for _, q := range []string{"wait=5", "since=" + url.QueryEscape(start) + "&wait=soon", "since=" + url.QueryEscape(start) + "&wait=-1"} {
		if r := w.as("et_sam", "GET", "/changes?"+q, nil); r.StatusCode != 400 {
			t.Errorf("%s: %d", q, r.StatusCode)
		}
	}
}

func TestEventsLongPollsShareTheStreamSlots(t *testing.T) {
	w := newWatch(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30, Streams: 2}})
	s, start := w.ready("et_sam", "/events")
	s.res.Body.Close()
	poll := "/changes?wait=20&since=" + url.QueryEscape(start)
	done := make(chan response, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- w.as("et_sam", "GET", poll, nil) }()
	}
	select {
	case r := <-done:
		t.Fatalf("early %d %s", r.StatusCode, r.body)
	case <-time.After(300 * time.Millisecond):
	}
	// both polls wait: the token's poll slots are taken, a third poll is refused
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := w.as("et_sam", "GET", "/changes?wait=0&since="+url.QueryEscape(start), nil)
		if r.StatusCode == 429 {
			if r.Header.Get("Retry-After") != "5" {
				t.Errorf("%v", r.Header)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the polls hold no slot: %d", r.StatusCode)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s, res := w.open("et_sam", "/events"); s == nil {
		t.Errorf("the streams are counted apart: %d", res.StatusCode)
	}
	// another token has its own slots
	if r := w.as("et_lea", "GET", "/changes?wait=0&since="+url.QueryEscape(start), nil); r.StatusCode != 200 {
		t.Errorf("another token: %d", r.StatusCode)
	}
	// the event ends both waits, and the slots are free again
	w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": "0100ABCD00030000"})
	for i := 0; i < 2; i++ {
		select {
		case r := <-done:
			if r.StatusCode != 200 {
				t.Errorf("%d", r.StatusCode)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a long poll did not end with the event")
		}
	}
	if r := w.as("et_sam", "GET", "/changes?wait=0&since="+url.QueryEscape(start), nil); r.StatusCode != 200 {
		t.Errorf("the slots are not free: %d", r.StatusCode)
	}
}

func TestEventsBadAndOldTokens(t *testing.T) {
	w := newWatch(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30, Keep: 2}})
	_, start := w.ready("et_sam", "/events")
	if _, res := w.open("et_sam", "/events", "Last-Event-ID", "lantern-conformance"); res.StatusCode != 400 {
		t.Errorf("a token never given: %d", res.StatusCode)
	}
	if _, res := w.open("et_sam", "/events?since=junk", "Last-Event-ID", start); res.StatusCode != 400 {
		t.Errorf("?since= wins over Last-Event-ID: %d", res.StatusCode)
	}
	for _, id := range []string{"0100ABCD00010000", "0100ABCD00020000", "0100ABCD00030000", "0100ABCD00040000"} {
		w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": id})
	}
	// only the last 2 events are kept: the start is gone
	if _, res := w.open("et_sam", "/events", "Last-Event-ID", start); res.StatusCode != 410 {
		t.Errorf("a token too old: %d", res.StatusCode)
	}
	if r := w.as("et_sam", "GET", "/changes?wait=1&since="+url.QueryEscape(start), nil); r.StatusCode != 410 {
		t.Errorf("a long poll from a token too old: %d %s", r.StatusCode, r.body)
	}
	// a token of changes that has no event in it is old for a stream
	if r := w.as("et_sam", "GET", "/changes?since="+url.QueryEscape(strings.Replace(start, "s_", "t_", 1)), nil); r.StatusCode != 400 {
		t.Errorf("%d", r.StatusCode)
	}
}

func TestEventsStreamLimit(t *testing.T) {
	w := newWatch(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30, Streams: 2}})
	var held []*stream
	for i := 0; i < 2; i++ {
		s, _ := w.ready("et_sam", "/events")
		held = append(held, s)
	}
	_, res := w.open("et_sam", "/events")
	if res.StatusCode != 429 || res.Header.Get("Retry-After") != "5" {
		t.Fatalf("%d %v", res.StatusCode, res.Header)
	}
	// another token has its own slots; the slot of a stream that ended is free again
	if s, _ := w.ready("et_lea", "/events"); s == nil {
		t.Fatal("another token")
	}
	held[0].res.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if s, res := w.open("et_sam", "/events"); s != nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the slot is not free: %d", res.StatusCode)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestEventsRevokedFrozenAndShutdown(t *testing.T) {
	w := newWatch(t, server.Options{})
	s, _ := w.ready("et_sam", "/events")
	devices, err := w.accounts.Devices(t.Context(), "sam")
	if err != nil || len(devices) != 1 {
		t.Fatal(devices, err)
	}
	if r := w.as("et_lea", "DELETE", "/admin/devices/"+devices[0].ID, nil); r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if !s.ended(7 * time.Second) {
		t.Error("the stream of a revoked token goes on")
	}
	// an account frozen
	f, _ := w.ready("et_kim", "/events")
	if r := w.json("et_lea", "PATCH", "/admin/users/kim", map[string]any{"schema": 1, "state": "frozen"}); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if !f.ended(7 * time.Second) {
		t.Error("the stream of a frozen account goes on")
	}
	// the server stops on purpose: shutdown, then the end
	l, _ := w.ready("et_lea", "/events")
	w.s.Shutdown()
	stop := l.until("shutdown")
	if stop.data != `{"retry":5,"schema":1}` || stop.id == "" {
		t.Errorf("%+v", stop)
	}
	if !l.ended(3 * time.Second) {
		t.Error("the stream does not end after shutdown")
	}
}

func TestEventsOfWhoMaySee(t *testing.T) {
	w := newWatch(t, server.Options{})
	kim, _ := w.ready("et_kim", "/events")
	sam, _ := w.ready("et_sam", "/events")
	lea, _ := w.ready("et_lea", "/events")
	w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": "0100ABCD00010000"})
	// the account's own request, and an admin's view of every account's, with its user
	var got map[string]any
	if err := json.Unmarshal([]byte(sam.until("request").data), &got); err != nil || got["user"] != nil {
		t.Errorf("sam: %v %v", got, err)
	}
	if err := json.Unmarshal([]byte(lea.until("request").data), &got); err != nil || got["user"] != "sam" {
		t.Errorf("lea: %v %v", got, err)
	}
	// a platform: this one's stream does not get the event of another's
	other, _ := w.ready("et_sam", "/events?platform=android")
	w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": "0100ABCD00020000"})
	sam.until("request")
	// a library change tells the callers that read the library
	if _, err := w.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: "0100AB1200010000", Name: "Lumen Drift", Genres: []string{"adventure"}}); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*stream{"kim": kim, "sam": sam, "lea": lea} {
		if b := s.until("library"); b.data != `{"families":["titles"],"platforms":["switch"],"schema":1}` {
			t.Errorf("%s: %s", name, b.data)
		}
	}
	// the stream of android got none of it: its next block is a heartbeat
	for {
		b, ok := other.next(7 * time.Second)
		if !ok {
			t.Fatal("ended")
		}
		if b.comment {
			break
		}
		t.Errorf("a stream of android got %+v", b)
	}
	// kim sees no request of sam, nor a pairing
	select {
	case b := <-kim.blocks:
		if b.event != "" {
			t.Errorf("kim got %+v", b)
		}
	default:
	}
}

func TestEventsRatingCap(t *testing.T) {
	w := newWatch(t, server.Options{})
	w.accounts.AddUser(server.User{Name: "kid", Scopes: []string{"library"}, RatingCap: &lantern.RatingCap{Age: ptr(int64(7))}})
	if _, err := w.accounts.AddToken("et_kid", "kid", "kid's Switch", []string{"library"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	kid, _ := w.ready("et_kid", "/events")
	adult, _ := w.ready("et_kim", "/events")
	if _, err := w.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: "0100ABCD00090000", Name: "Night Garden", Genres: []string{"action"},
		Ratings: []lantern.Rating{{System: "PEGI", Rating: "18"}}}); err != nil {
		t.Fatal(err)
	}
	if b := adult.until("library"); !strings.Contains(b.data, "titles") {
		t.Errorf("%+v", b)
	}
	// a change the cap hides gives the capped caller no event, not even an empty one: its next block is a heartbeat
	for {
		b, ok := kid.next(7 * time.Second)
		if !ok {
			t.Fatal("ended")
		}
		if b.comment {
			break
		}
		t.Errorf("a capped caller got %+v", b)
	}
	// one it sees goes to it
	if _, err := w.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: "0100ABCD00092000", Name: "Day Garden", Ratings: []lantern.Rating{{System: "PEGI", Rating: "3"}}}); err != nil {
		t.Fatal(err)
	}
	if b := kid.until("library"); !strings.Contains(b.data, "titles") {
		t.Errorf("%+v", b)
	}
}

func TestEventsSaveAndPairing(t *testing.T) {
	w := newWatch(t, server.Options{})
	sam, _ := w.ready("et_sam", "/events")
	lea, _ := w.ready("et_lea", "/events")
	data := zipOf(t, 100)
	if r := w.post("et_sam", saveTitle, data); r.StatusCode != 201 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	var save map[string]any
	if err := json.Unmarshal([]byte(sam.until("save").data), &save); err != nil || save["title_id"] != saveTitle || save["platform"] != "switch" ||
		save["save_id"] == nil || save["created"] == nil || save["device"] != "sam's Switch" {
		t.Errorf("%v %v", save, err)
	}
	// leah's stream, of another account, gets none of it; a pairing that waits goes to the admin
	if r := w.do("POST", "/api/lantern/v1/pairing", []byte(`{"schema":1,"device":"Tablet","scopes":["library"]}`), "Content-Type", "application/json"); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	var pairing map[string]any
	if err := json.Unmarshal([]byte(lea.until("pairing").data), &pairing); err != nil || pairing["device"] != "Tablet" || pairing["code"] == nil ||
		pairing["id"] == nil || pairing["expires"] == nil || pairing["schema"] != float64(1) {
		t.Errorf("%v %v", pairing, err)
	}
}

func TestGrants(t *testing.T) {
	w := newWatch(t, server.Options{GrantLifetime: 120})
	var hello lantern.Handshake
	w.get("/", "Authorization", "Bearer et_lea").json(t, &hello)
	key := lantern.GrantKey(hello.Peers)
	if key == nil || hello.Peers.GrantLifetime != 120 || hello.Features["peers"] != 1 {
		t.Fatalf("%+v", hello.Peers)
	}
	// the same for every caller (L-19.3-3)
	var anon lantern.Handshake
	w.do("GET", "/.well-known/lantern", nil).json(t, &anon)
	if anon.Peers == nil || anon.Peers.Key != hello.Peers.Key {
		t.Errorf("%+v", anon.Peers)
	}
	apps, _ := w.apps("?platform=switch&page_size=5", "Authorization", "Bearer et_lea")
	app := apps.Items[0]
	r := w.as("et_lea", "GET", "/grants/sha256/"+app.SHA256, nil)
	if r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "grant")
	var grant lantern.Grant
	r.json(t, &grant)
	now := w.clk.now().Unix()
	payload := lantern.VerifyGrant(grant.Grant, map[string]string{uid: hello.Peers.Key}, now)
	if payload == nil || payload.SHA256 != app.SHA256 || payload.Size != app.Size || payload.Exp != now+120 || grant.Expires != "2026-12-04T12:02:00Z" {
		t.Errorf("%+v %+v", payload, grant)
	}
	// the grant of another server's uid does not verify
	if lantern.VerifyGrant(grant.Grant, map[string]string{"another": hello.Peers.Key}, now) != nil {
		t.Error("a grant verified for another server")
	}
	// 404 for a file the server has not, upper case, and anonymously 401 on a private server
	for _, sha := range []string{strings.Repeat("0", 64), strings.ToUpper(app.SHA256)} {
		if r := w.as("et_lea", "GET", "/grants/sha256/"+sha, nil); r.StatusCode != 404 {
			t.Errorf("%s: %d", sha, r.StatusCode)
		}
	}
	if r := w.do("GET", "/api/lantern/v1/grants/sha256/"+app.SHA256, nil); r.StatusCode != 401 {
		t.Errorf("anonymous: %d", r.StatusCode)
	}
	// a file of another platform than the one named is none for that caller
	if r := w.as("et_lea", "GET", "/grants/sha256/"+app.SHA256+"?platform=android", nil); r.StatusCode != 404 {
		t.Errorf("another platform: %d", r.StatusCode)
	}
	// a server without a key offers none
	plain := newFixture(t, server.Options{})
	if r := plain.get("/grants/sha256/" + app.SHA256); r.StatusCode != 404 {
		t.Errorf("no grant key: %d", r.StatusCode)
	}
	if _, err := server.New(w.lib, server.Options{UID: uid, Name: "x", GrantKey: []byte("short")}); err == nil {
		t.Error("a short grant key")
	}
	if _, err := server.New(w.lib, server.Options{UID: uid, Name: "x", GrantKey: demo.GrantKey(), GrantLifetime: 901}); err == nil {
		t.Error("a grant of more than 900 seconds")
	}
}

func TestGrantsAndChunksFollowTheRatingCap(t *testing.T) {
	w := newWatch(t, server.Options{})
	if _, err := w.lib.AddTitle(lantern.Title{Platform: "switch", TitleID: "0100AB1200010000", Name: "Lumen Drift", Ratings: []lantern.Rating{{System: "PEGI", Rating: "18"}}}); err != nil {
		t.Fatal(err)
	}
	w.accounts.AddUser(server.User{Name: "kid", Scopes: []string{"library"}, RatingCap: &lantern.RatingCap{Age: ptr(int64(7))}})
	if _, err := w.accounts.AddToken("et_kid", "kid", "kid's Switch", []string{"library"}, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	apps, _ := w.apps("?platform=switch&page_size=50", "Authorization", "Bearer et_lea")
	var hidden, shown lantern.App
	for _, a := range apps.Items {
		if a.TitleID == "0100AB1200010000" && a.Size > 0 {
			hidden = a
		} else if a.TitleID == "0100CD3400020000" && a.Size > 0 {
			shown = a
		}
	}
	for _, path := range []string{"/grants/sha256/", "/chunks/sha256/"} {
		if r := w.as("et_kid", "GET", path+hidden.SHA256, nil); r.StatusCode != 404 {
			t.Errorf("%s of a hidden file: %d", path, r.StatusCode)
		}
		if r := w.as("et_kid", "GET", path+shown.SHA256, nil); r.StatusCode != 200 {
			t.Errorf("%s of a shown file: %d %s", path, r.StatusCode, r.body)
		}
	}
}

func TestChunkIndexes(t *testing.T) {
	w := newWatch(t, server.Options{})
	apps, _ := w.apps("?platform=switch&page_size=50", "Authorization", "Bearer et_lea")
	var checked int
	for _, a := range apps.Items {
		if a.Size == 0 {
			if a.Chunks != nil { // an empty file has no chunks (SPEC.md § 22.1)
				t.Errorf("an empty file with chunks: %+v", a)
			}
			continue
		}
		if a.Chunks == nil || a.Chunks.URL != "/api/lantern/v1/chunks/sha256/"+a.SHA256 {
			t.Fatalf("%+v", a.Chunks)
		}
		r := w.as("et_lea", "GET", "/chunks/sha256/"+a.SHA256, nil)
		if r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/json" || !strings.Contains(r.Header.Get("Cache-Control"), "immutable") {
			t.Fatalf("%d %v", r.StatusCode, r.Header)
		}
		if int64(len(r.body)) != a.Chunks.Size || lantern.SHA256Hex(r.body) != a.Chunks.SHA256 {
			t.Errorf("the index's bytes are not of the size and SHA-256 chunks gives")
		}
		if _, err := lantern.ReadChunkIndex(r.body, a.Chunks, a.SHA256, a.Size); err != nil {
			t.Errorf("%v", err)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no app with chunks")
	}
	if r := w.as("et_lea", "GET", "/chunks/sha256/"+strings.Repeat("0", 64), nil); r.StatusCode != 404 {
		t.Errorf("%d", r.StatusCode)
	}
	// a library without chunks offers no deltas
	plain := newFixtureOver(t, server.NewMemoryLibrary("/api/lantern"), server.Options{})
	var hello lantern.Handshake
	plain.get("/").json(t, &hello)
	if hello.Features["deltas"] != 0 || hello.Features["events"] != 0 || hello.Features["peers"] != 0 || hello.Features["sync"] != 0 {
		t.Errorf("%v", hello.Features)
	}
}

func TestHandshakeOfEventsAndSync(t *testing.T) {
	w := newWatch(t, server.Options{Events: &server.EventOptions{Heartbeat: 20, Streams: 3, Wait: 90}})
	var hello lantern.Handshake
	w.as("et_lea", "GET", "/", nil).json(t, &hello)
	l := hello.Limits
	if l.Heartbeat == nil || *l.Heartbeat != 20 || *l.EventStreams != 3 || *l.Wait != 90 || *l.SyncItems != server.DefaultSyncItems {
		t.Errorf("%+v", l)
	}
	for _, f := range []string{"events", "peers", "sync", "deltas"} {
		if hello.Features[f] != 1 {
			t.Errorf("%s: %v", f, hello.Features)
		}
	}
	// kim reads no event but the library's, and no sync data
	w.as("et_kim", "GET", "/", nil).json(t, &hello)
	if hello.Features["events"] != 1 || hello.Features["sync"] != 0 {
		t.Errorf("kim: %v", hello.Features)
	}
	if r := w.as("et_kim", "GET", "/sync", nil); r.StatusCode != 403 {
		t.Errorf("%d", r.StatusCode)
	}
	if _, err := server.New(w.lib, server.Options{UID: uid, Name: "x", Events: &server.EventOptions{Heartbeat: 3}}); err == nil {
		t.Error("a heartbeat of 3 seconds")
	}
	if _, err := server.New(w.lib, server.Options{UID: uid, Name: "x", Sync: server.NewMemorySync(0)}); err == nil {
		t.Error("sync data without accounts")
	}
}

const wishKey = "switch/0100AB1200010000"

func wish(key string) map[string]any {
	platform, id, _ := strings.Cut(key, "/")
	return map[string]any{"platform": platform, "title_id": id}
}

func (w *watch) sync(token, method, path string, doc any, headers ...string) response {
	w.t.Helper()
	if doc == nil {
		return w.as(token, method, path, nil, headers...)
	}
	return w.json(token, method, path, doc, headers...)
}

type syncDoc struct {
	Generation string `json:"generation"`
	Rev        int64  `json:"rev"`
	Next       *string
	Items      []struct {
		Key     string `json:"key"`
		Value   map[string]any
		Deleted bool
		Updated string
		Rev     int64
	}
}

func (w *watch) write(token, collection, generation string, items ...map[string]any) response {
	return w.sync(token, "PATCH", "/sync/"+collection, map[string]any{"schema": 1, "generation": generation, "items": items})
}

func (w *watch) generation(token string) string {
	var doc syncDoc
	w.sync(token, "GET", "/sync", nil).json(w.t, &doc)
	return doc.Generation
}

func TestSyncMergeAndRead(t *testing.T) {
	w := newWatch(t, server.Options{})
	var overview struct {
		Device      string
		Generation  string
		Collections map[string]struct{ Rev, Items int64 }
	}
	r := w.sync("et_sam", "GET", "/sync", nil)
	r.valid(t, "sync")
	r.json(t, &overview)
	if len(overview.Device) != 18 || !strings.HasPrefix(overview.Generation, "g_") || overview.Collections["wishes"].Rev != 0 {
		t.Fatalf("%s", r.body)
	}
	gen := overview.Generation
	at := func(second int) string {
		return time.Date(2026, 12, 4, 11, 0, second, 0, time.UTC).Format("2006-01-02T15:04:05.000Z")
	}
	item := func(key string, second int) map[string]any {
		return map[string]any{"key": key, "value": wish(key), "updated": at(second)}
	}
	// a write answers each item as the server keeps it
	r = w.write("et_sam", "wishes", gen, item(wishKey, 10), item("switch/0100CD3400020000", 11))
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	r.valid(t, "sync-collection")
	var doc syncDoc
	r.json(t, &doc)
	if doc.Rev != 2 || len(doc.Items) != 2 || doc.Items[0].Rev != 1 || doc.Items[1].Rev != 2 {
		t.Fatalf("%s", r.body)
	}
	// an older item is not kept, and is answered as the server has it; a later one is
	older := item(wishKey, 5)
	older["value"] = map[string]any{"platform": "switch", "title_id": "0100AB1200010000", "name": "older"}
	r = w.write("et_sam", "wishes", gen, older)
	r.json(t, &doc)
	if doc.Rev != 2 || doc.Items[0].Updated != at(10) || doc.Items[0].Value["name"] != nil {
		t.Errorf("an older item: %s", r.body)
	}
	newer := item(wishKey, 20)
	newer["value"] = map[string]any{"platform": "switch", "title_id": "0100AB1200010000", "name": "newer"}
	r = w.write("et_sam", "wishes", gen, newer)
	r.json(t, &doc)
	if doc.Rev != 3 || doc.Items[0].Value["name"] != "newer" || doc.Items[0].Rev != 3 {
		t.Errorf("a later item: %s", r.body)
	}
	// on the same time a deletion wins, and is kept as a deletion with a rev
	r = w.write("et_sam", "wishes", gen, map[string]any{"key": wishKey, "deleted": true, "updated": at(20)})
	r.json(t, &doc)
	if doc.Rev != 4 || !doc.Items[0].Deleted || doc.Items[0].Rev != 4 {
		t.Errorf("a deletion: %s", r.body)
	}
	// read: without since, the live items; with since, the changes after it, deletions included
	r = w.sync("et_sam", "GET", "/sync/wishes", nil)
	r.valid(t, "sync-collection")
	r.json(t, &doc)
	if len(doc.Items) != 1 || doc.Items[0].Key != "switch/0100CD3400020000" || doc.Rev != 4 || doc.Next != nil {
		t.Errorf("%s", r.body)
	}
	r = w.sync("et_sam", "GET", "/sync/wishes?since=2", nil)
	r.json(t, &doc)
	if len(doc.Items) != 1 || !doc.Items[0].Deleted || doc.Items[0].Rev != 4 {
		t.Errorf("since 2: %s", r.body)
	}
	if r := w.sync("et_sam", "GET", "/sync/wishes?since=99", nil); r.StatusCode != 400 {
		t.Errorf("a revision never given: %d", r.StatusCode)
	}
	if r := w.sync("et_sam", "GET", "/sync/wishes?since=soon", nil); r.StatusCode != 400 {
		t.Errorf("%d", r.StatusCode)
	}
	if r := w.sync("et_sam", "GET", "/sync/nothing", nil); r.StatusCode != 404 {
		t.Errorf("%d", r.StatusCode)
	}
	// a page, with its cursor
	for i := 0; i < 5; i++ {
		if r := w.write("et_sam", "wishes", gen, item("switch/0100ABCD0000"+string("24680"[i])+"000", 30+i)); r.StatusCode != 200 {
			t.Fatalf("%d %s", r.StatusCode, r.body)
		}
	}
	r = w.sync("et_sam", "GET", "/sync/wishes?page_size=2", nil)
	r.json(t, &doc)
	if len(doc.Items) != 2 || doc.Next == nil {
		t.Fatalf("%s", r.body)
	}
	seen := len(doc.Items)
	for doc.Next != nil {
		next := *doc.Next
		doc = syncDoc{}
		w.sync("et_sam", "GET", "/sync/wishes?page_size=2&cursor="+url.QueryEscape(next), nil).json(t, &doc)
		seen += len(doc.Items)
	}
	if seen != 6 {
		t.Errorf("%d items over the pages", seen)
	}
	// an account reads its own data only
	var lea syncDoc
	w.sync("et_lea", "GET", "/sync/wishes", nil).json(t, &lea)
	if len(lea.Items) != 0 {
		t.Errorf("%+v", lea)
	}
	// the time of a device ahead of the clock is taken as the server's (L-20.4-2)
	ahead := item("switch/0100ABCD0000A000", 0)
	ahead["updated"] = "2100-01-01T00:00:00.000Z"
	r = w.write("et_sam", "wishes", gen, ahead)
	r.json(t, &doc)
	if doc.Items[0].Updated != "2026-12-04T12:00:00.000Z" {
		t.Errorf("%s", r.body)
	}
}

func TestSyncRefusals(t *testing.T) {
	w := newWatch(t, server.Options{})
	gen := w.generation("et_sam")
	item := map[string]any{"key": wishKey, "value": wish(wishKey), "updated": "2026-12-04T11:00:00.000Z"}
	if r := w.write("et_sam", "wishes", gen, item); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	// If-Match: all or nothing
	other := map[string]any{"key": "switch/0100CD3400020000", "value": wish("switch/0100CD3400020000"), "updated": "2026-12-04T11:00:00.000Z"}
	r := w.sync("et_sam", "PATCH", "/sync/wishes", map[string]any{"schema": 1, "generation": gen, "items": []any{other}}, "If-Match", `"`+gen+`-0"`)
	if r.StatusCode != 412 || !strings.Contains(string(r.body), "precondition_failed") {
		t.Errorf("%d %s", r.StatusCode, r.body)
	}
	var doc syncDoc
	w.sync("et_sam", "GET", "/sync/wishes", nil).json(t, &doc)
	if len(doc.Items) != 1 {
		t.Errorf("a write refused by If-Match changed %d items", len(doc.Items))
	}
	if r := w.sync("et_sam", "PATCH", "/sync/wishes", map[string]any{"schema": 1, "generation": gen, "items": []any{other}}, "If-Match", `"`+gen+`-1"`); r.StatusCode != 200 {
		t.Errorf("If-Match of now: %d %s", r.StatusCode, r.body)
	}
	// another generation: 409
	if r := w.write("et_sam", "wishes", "g_other", item); r.StatusCode != 409 {
		t.Errorf("%d", r.StatusCode)
	}
	// installed: a device writes its own item only
	var overview struct{ Device string }
	w.sync("et_sam", "GET", "/sync", nil).json(t, &overview)
	mine := map[string]any{"key": overview.Device, "updated": "2026-12-04T11:00:00.000Z", "value": map[string]any{
		"device": "Sam's Switch", "platform": "switch", "apps": []any{map[string]any{"app_id": "0100AB1200010000", "version_code": 0}}, "homebrew": []any{}}}
	if r := w.write("et_sam", "installed", gen, mine); r.StatusCode != 200 {
		t.Errorf("its own: %d %s", r.StatusCode, r.body)
	}
	foreign := map[string]any{"key": "d_0123456789abcdef", "updated": "2026-12-04T11:00:00.000Z", "deleted": true}
	if r := w.write("et_sam", "installed", gen, foreign); r.StatusCode != 403 {
		t.Errorf("another device's: %d %s", r.StatusCode, r.body)
	}
	// forms
	bad := map[string]map[string]any{
		"a key without a platform": {"key": "0100AB1200010000", "value": wish(wishKey), "updated": "2026-12-04T11:00:00.000Z"},
		"a value of another key":   {"key": wishKey, "value": wish("switch/0100CD3400020000"), "updated": "2026-12-04T11:00:00.000Z"},
		"no time":                  {"key": wishKey, "value": wish(wishKey)},
		"a time in minutes":        {"key": wishKey, "value": wish(wishKey), "updated": "2026-12-04T11:00Z"},
		"a value and a deletion":   {"key": wishKey, "value": wish(wishKey), "deleted": true, "updated": "2026-12-04T11:00:00.000Z"},
		"neither":                  {"key": wishKey, "updated": "2026-12-04T11:00:00.000Z"},
		"a rev":                    {"key": wishKey, "value": wish(wishKey), "updated": "2026-12-04T11:00:00.000Z", "rev": 3},
	}
	for name, it := range bad {
		if r := w.write("et_sam", "wishes", gen, it); r.StatusCode != 400 {
			t.Errorf("%s: %d %s", name, r.StatusCode, r.body)
		}
	}
	if r := w.write("et_sam", "wishes", gen); r.StatusCode != 400 {
		t.Errorf("no item: %d", r.StatusCode)
	}
	if r := w.write("et_sam", "wishes", gen, item, item); r.StatusCode != 400 {
		t.Errorf("a key twice: %d", r.StatusCode)
	}
	if r := w.json("et_sam", "PATCH", "/sync/wishes", map[string]any{"schema": 2, "generation": gen, "items": []any{item}}); r.StatusCode != 422 {
		t.Errorf("schema 2: %d", r.StatusCode)
	}
}

func TestSyncLimitsDeletionsAndErasing(t *testing.T) {
	w := newWatch(t, server.Options{})
	// limits.sync_items is 413 beyond
	lim := newLimited(t, 2)
	gen := lim.generation("et_sam")
	item := func(id string) map[string]any {
		key := "switch/0100ABCD0000" + id + "000"
		return map[string]any{"key": key, "value": wish(key), "updated": "2026-12-04T11:00:00.000Z"}
	}
	if r := lim.write("et_sam", "wishes", gen, item("2"), item("4")); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if r := lim.write("et_sam", "wishes", gen, item("6")); r.StatusCode != 413 {
		t.Errorf("%d", r.StatusCode)
	}
	if r := lim.write("et_sam", "wishes", gen, item("2")); r.StatusCode != 200 {
		t.Errorf("an item it has: %d", r.StatusCode)
	}

	// erasing a collection: no item, a new generation, the other collection's data stays? no: the account's generation changes
	var events *stream
	events, _ = w.ready("et_sam", "/events")
	gen = w.generation("et_sam")
	w.write("et_sam", "wishes", gen, item("2"))
	events.until("sync")
	if r := w.sync("et_sam", "DELETE", "/sync/wishes", nil); r.StatusCode != 204 {
		t.Fatalf("%d", r.StatusCode)
	}
	var doc syncDoc
	w.sync("et_sam", "GET", "/sync/wishes", nil).json(t, &doc)
	if len(doc.Items) != 0 || doc.Generation == gen || doc.Rev != 0 {
		t.Errorf("%+v", doc)
	}
	// the other devices learn it: an event, and a write of the old generation is a 409
	b := events.until("sync")
	if b.data != `{"collection":"wishes","rev":0,"schema":1}` {
		t.Errorf("%s", b.data)
	}
	if r := w.write("et_sam", "wishes", gen, item("2")); r.StatusCode != 409 {
		t.Errorf("a write of the old generation: %d", r.StatusCode)
	}
	// every collection
	gen = w.generation("et_sam")
	if r := w.sync("et_sam", "DELETE", "/sync", nil); r.StatusCode != 204 || w.generation("et_sam") == gen {
		t.Errorf("%d", r.StatusCode)
	}
	for _, name := range []string{"installed", "wishes"} {
		if b := events.until("sync"); !strings.Contains(b.data, `"collection":`) {
			t.Errorf("%s: %s", name, b.data)
		}
	}
}

func newLimited(t *testing.T, limit int) *watch {
	return newWatch(t, server.Options{Sync: server.NewMemorySync(limit)})
}

func TestSyncKeepsDeletionsAndDropsThemWhenOld(t *testing.T) {
	store := server.NewMemorySync(0)
	store.SetRetention(time.Millisecond)
	ctx := t.Context()
	del := lantern.SyncDeletion(wishKey, time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC).UnixMilli())
	gen, _, _, err := store.Merge(ctx, "sam", "wishes", mustGeneration(t, store), []lantern.SyncItem{del}, server.SyncMergeOptions{Now: time.Now(), Skew: 300})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	// the deletion is old: a client that read before it must read the collection whole (L-20.3-1)
	_, _, _, err = store.Read(ctx, "sam", "wishes", ptr(int64(0)))
	var p *server.Problem
	if !errors.As(err, &p) || p.Status != 410 {
		t.Errorf("%v (generation %s)", err, gen)
	}
}

func mustGeneration(t *testing.T, store *server.MemorySync) string {
	t.Helper()
	gen, _, err := store.Overview(t.Context(), "sam")
	if err != nil {
		t.Fatal(err)
	}
	return gen
}

func TestDeletingAnAccountErasesItsSyncData(t *testing.T) {
	w := newWatch(t, server.Options{})
	gen := w.generation("et_sam")
	item := map[string]any{"key": wishKey, "value": wish(wishKey), "updated": "2026-12-04T11:00:00.000Z"}
	if r := w.write("et_sam", "wishes", gen, item); r.StatusCode != 200 {
		t.Fatalf("%d", r.StatusCode)
	}
	if r := w.as("et_lea", "DELETE", "/admin/users/sam?confirm=sam", nil); r.StatusCode != 204 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	_, collections, err := w.store.Overview(t.Context(), "sam")
	if err != nil || collections["wishes"].Items != 0 || collections["wishes"].Rev != 0 {
		t.Errorf("%+v %v", collections, err)
	}
}

// GO-3: the slots are counted against the token, however its Authorization header is spelled (the
// authentication reads `Bearer T`, `bearer T` and `Bearer  T` alike).
func TestEventsStreamSlotsAreByTokenNotByHeader(t *testing.T) {
	w := newWatch(t, server.Options{Events: &server.EventOptions{Heartbeat: 5, Wait: 30, Streams: 2}})
	for _, spelled := range []string{"Bearer et_sam", "bearer et_sam"} {
		s, res := w.open("et_sam", "/events", "Authorization", spelled)
		if s == nil {
			t.Fatalf("%q: %d", spelled, res.StatusCode)
		}
		defer s.res.Body.Close()
	}
	_, res := w.open("et_sam", "/events", "Authorization", "Bearer  et_sam")
	if res.StatusCode != 429 {
		t.Fatalf("a third spelling of the same token got its own slot: %d", res.StatusCode)
	}
}
