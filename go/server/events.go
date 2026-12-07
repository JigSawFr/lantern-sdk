// SPDX-License-Identifier: MIT

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Events (SPEC.md § 18): what changed, pushed on a stream (Server-Sent Events) or read by long polling, to the
// callers that may see it.

// EventOptions are the limits of the events a server offers (Options.Events): zero values are the defaults.
type EventOptions struct {
	// Heartbeat is the seconds between two lines on a stream at most (`limits.heartbeat`: 5 to 60, default 15).
	Heartbeat int
	// Streams is how many streams a token holds at once (`limits.event_streams`, 1 or more, default 2); an
	// anonymous caller, an address.
	Streams int
	// Wait is the longest wait of a long poll in seconds (`limits.wait`: 30 to 300, default 60).
	Wait int
	// Keep is how many events are kept: an id older than the last Keep is gone, 410 (default 10000).
	Keep int
	// Lifetime is how long a stream stays open before the server ends it (default one hour); a client then
	// connects again with the last id it read.
	Lifetime time.Duration
	// Retry is the seconds a client waits before it connects again, which the stream and `shutdown` say
	// (default 5).
	Retry int
}

func (o EventOptions) withDefaults() (EventOptions, error) {
	if o.Heartbeat == 0 {
		o.Heartbeat = 15
	}
	if o.Streams == 0 {
		o.Streams = 2
	}
	if o.Wait == 0 {
		o.Wait = 60
	}
	if o.Keep == 0 {
		o.Keep = 10000
	}
	if o.Lifetime == 0 {
		o.Lifetime = time.Hour
	}
	if o.Retry == 0 {
		o.Retry = 5
	}
	if o.Heartbeat < 5 || o.Heartbeat > 60 || o.Streams < 1 || o.Wait < 30 || o.Wait > 300 || o.Keep < 1 || o.Lifetime < 0 ||
		o.Retry < 1 || o.Retry > 3600 {
		return o, errors.New("lantern: events: Heartbeat is 5 to 60 seconds, Streams 1 or more, Wait 30 to 300 seconds, Retry 1 to 3600 (SPEC.md § 18.4)")
	}
	return o, nil
}

// LibraryChange is something of a library that changed, for the event `library` (SPEC.md § 18.2): its family
// (`apps`, `titles`, `homebrew` or `cheats`), its platform, and what a rating cap reads it by: the title it is
// about, or its own ratings (a homebrew entry's).
type LibraryChange struct {
	Family, Platform, TitleID string
	Ratings                   []lantern.Rating
}

// ChangeSource is a library that tells the server of its changes, for the events: MemoryLibrary is one. The server
// calls OnChange once, at its start, with a function the library calls at each change, with the position of its
// journal after it (0 without a journal). The function does not call back into the library.
type ChangeSource interface {
	OnChange(listen func(position int64, changes []LibraryChange))
}

// eventScopes are the scopes each event asks for (SPEC.md § 18.2); `ready` and `shutdown` go to every stream.
var eventScopes = map[string]string{
	"library": "library", "request": "requests", "save": "saves", "pairing": "admin", "sync": "sync.read",
}

// recorded is an event as kept: its sequence number and id, its type and data, and who may see it.
type recorded struct {
	seq      int64
	id       string
	event    string
	data     map[string]any
	scope    string // "" for every stream
	user     string // the account it is about, "" for any
	platform string
	titleID  string
	changes  []LibraryChange
}

// hub keeps the events and wakes the streams and the long polls.
type hub struct {
	opts  EventOptions
	epoch string

	mu       sync.Mutex
	seq      int64
	floor    int64 // the sequence numbers at or below it are gone
	events   []*recorded
	changed  chan struct{} // closed at each event, and replaced
	streams  map[string]int
	stopping chan struct{}
	stopOnce sync.Once
}

func newHub(opts EventOptions) *hub {
	return &hub{opts: opts, epoch: randomID("", 4), changed: make(chan struct{}), streams: map[string]int{}, stopping: make(chan struct{})}
}

// emit keeps an event and wakes whoever waits; id makes its id from its sequence number.
func (h *hub) emit(e *recorded, id func(seq int64) string) *recorded {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	e.seq, e.id = h.seq, id(h.seq)
	h.events = append(h.events, e)
	if len(h.events) > h.opts.Keep {
		dropped := h.events[:len(h.events)-h.opts.Keep]
		h.floor = dropped[len(dropped)-1].seq
		h.events = slices.Clone(h.events[len(dropped):])
	}
	h.wakeLocked()
	return e
}

func (h *hub) wakeLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// wake wakes the streams and the long polls with nothing new: a token revoked, an account frozen.
func (h *hub) wake() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wakeLocked()
}

// wait is the channel closed at the next event or wake; take it before reading what follows a position, so
// that nothing falls between the two.
func (h *hub) wait() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changed
}

// state is the last sequence number and the floor.
func (h *hub) state() (seq, floor int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seq, h.floor
}

// after are the events after seq, up to the last.
func (h *hub) after(seq int64) []*recorded {
	h.mu.Lock()
	defer h.mu.Unlock()
	i := sort.Search(len(h.events), func(i int) bool { return h.events[i].seq > seq })
	return slices.Clone(h.events[i:])
}

// take reserves a stream's slot for key; false beyond the limit.
func (h *hub) take(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams[key] >= h.opts.Streams {
		return false
	}
	h.streams[key]++
	return true
}

func (h *hub) release(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams[key] <= 1 {
		delete(h.streams, key)
	} else {
		h.streams[key]--
	}
}

func (h *hub) stop() { h.stopOnce.Do(func() { close(h.stopping) }) }

// token is a token of /v1/changes (kind "s") that is also an event's id (L-18.1-1): a journal's position, and the
// events' epoch and sequence number.
type eventToken struct {
	E string `json:"e"`           // the journal's epoch
	N int64  `json:"n"`           // its position
	V string `json:"v,omitempty"` // the events' epoch
	M *int64 `json:"m,omitempty"` // the last event
}

// journalPoint is the journal's epoch and position now; "" and 0 for a library without one.
func (s *Server) journalPoint() (string, int64) {
	if j := s.journal(); j != nil {
		return j.Epoch(), j.Position()
	}
	return "", 0
}

func (s *Server) eventID(epoch string, position, seq int64) string {
	return s.cursors.sealer.seal("s", eventToken{E: epoch, N: position, V: s.events.epoch, M: &seq})
}

// emit keeps an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) for the streams that may
// see it. It does nothing without events.
func (s *Server) emit(event string, data map[string]any, user, platform, titleID string) {
	if s.events == nil {
		return
	}
	epoch, position := s.journalPoint()
	s.emitAt(epoch, position, &recorded{event: event, data: data, scope: eventScopes[event], user: user, platform: platform, titleID: titleID})
}

func (s *Server) emitAt(epoch string, position int64, e *recorded) {
	s.events.emit(e, func(seq int64) string { return s.eventID(epoch, position, seq) })
}

// LibraryChanged tells the server that the library changed, for the event `library` (SPEC.md § 18.2), each caller
// being told only of the families and platforms of which it sees a change. A MemoryLibrary does it by itself; call it
// from a library that does not implement ChangeSource.
func (s *Server) LibraryChanged(changes ...LibraryChange) {
	if s.events == nil || len(changes) == 0 {
		return
	}
	epoch, position := s.journalPoint()
	s.libraryChangedAt(epoch, position, changes)
}

func (s *Server) libraryChangedAt(epoch string, position int64, changes []LibraryChange) {
	s.emitAt(epoch, position, &recorded{event: "library", data: map[string]any{"schema": lantern.Schema}, scope: "library", changes: changes})
}

// Shutdown tells every stream that the server stops (`shutdown`, L-18.2-2), and ends them: call it before the
// application stops on purpose (http.Server.RegisterOnShutdown(s.Shutdown)). A stream opened after it ends at
// once.
func (s *Server) Shutdown() {
	if s.events != nil {
		s.events.stop()
	}
}

// wakeStreams makes the streams look again at their token: one revoked, an account frozen or deleted ends its streams
// (L-18.1-8).
func (s *Server) wakeStreams() {
	if s.events != nil {
		s.events.wake()
	}
}

// canSee is an event's data for this caller, or false when it may not see it (SPEC.md § 18.2): of its scopes and its
// account, of its platform when it named one, within its rating cap. hide tells what its cap hides.
func canSee(c *caller, platform string, hide func(platform, titleID string) bool, rec *recorded) (map[string]any, bool) {
	if rec.event == "ready" || rec.event == "shutdown" {
		return rec.data, true
	}
	admin := slices.Contains(c.scopes, "admin")
	adminSees := rec.event == "request" && admin // every account's requests (SPEC.md § 11, L-11-6)
	if rec.scope == "" || (!slices.Contains(c.scopes, rec.scope) && !adminSees) {
		return nil, false
	}
	if rec.event == "library" {
		families, platforms := map[string]bool{}, map[string]bool{}
		for _, ch := range rec.changes {
			if platform != "" && ch.Platform != platform {
				continue
			}
			hidden := false
			if c.cap != nil {
				if ch.Ratings != nil {
					hidden = lantern.HiddenByCap(ch.Ratings, c.cap)
				} else if ch.TitleID != "" {
					hidden = hide(ch.Platform, ch.TitleID)
				}
			}
			if !hidden {
				families[ch.Family], platforms[ch.Platform] = true, true
			}
		}
		if len(families) == 0 {
			return nil, false
		}
		return map[string]any{"schema": lantern.Schema, "families": sortedKeys(families), "platforms": sortedKeys(platforms)}, true
	}
	if rec.user != "" && rec.user != c.name && !adminSees {
		return nil, false
	}
	if platform != "" && rec.platform != "" && rec.platform != platform {
		return nil, false
	}
	if c.cap != nil && rec.titleID != "" && rec.platform != "" && hide(rec.platform, rec.titleID) {
		return nil, false
	}
	if adminSees && rec.user != "" { // an administrator is told whose request it is
		out := make(map[string]any, len(rec.data)+1)
		for k, v := range rec.data {
			out[k] = v
		}
		out["user"] = rec.user
		return out, true
	}
	return rec.data, true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// eventStart is the sequence number a stream or a long poll starts after: the token's, or now's without one.
// A token the server never gave is a 400, one too old (another process, a start before, events dropped) a 410
// (L-18.1-4).
//
// It also gives the id to answer `ready` with: one made again from what the token holds, never the text the client sent.
func (s *Server) eventStart(since string) (int64, string, *Problem) {
	seq, floor := s.events.state()
	if since == "" {
		epoch, position := s.journalPoint()
		return seq, s.eventID(epoch, position, seq), nil
	}
	raw, err := s.cursors.sealer.open("s", since)
	if err != nil {
		return 0, "", badRequest("Unknown event id: one this server never gave.")
	}
	var tok eventToken
	if err := json.Unmarshal(raw, &tok); err != nil {
		return 0, "", badRequest("Unknown event id.")
	}
	if tok.M == nil || tok.V != s.events.epoch || *tok.M < floor {
		return 0, "", Gone("This event id is too old for this server: read again, then connect without one.")
	}
	if *tok.M > seq {
		return 0, "", badRequest("Unknown event id: one this server never gave.")
	}
	return *tok.M, s.eventID(tok.E, tok.N, *tok.M), nil
}

// hideFor is what the caller's rating cap hides, read when an event needs it.
func (s *Server) hideFor(r *http.Request, c *caller) func(platform, titleID string) bool {
	var hide func(string, string) bool
	return func(platform, titleID string) bool {
		if hide == nil {
			h, err := s.hider(r, c)
			if err != nil { // what is not known to be shown is hidden
				return true
			}
			hide = h
		}
		return hide(platform, titleID)
	}
}

// streamKey is what a stream's slot is counted against: the token, or an anonymous caller's address.
func (s *Server) streamKey(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		// The token alone: `Bearer T`, `bearer T` and `Bearer  T` are one caller (the authentication reads
		// them alike), so they share their slots.
		if _, token, ok := strings.Cut(h, " "); ok {
			h = strings.TrimSpace(token)
		}
		sum := sha256.Sum256([]byte(h))
		return "t:" + hex.EncodeToString(sum[:])
	}
	return "a:" + s.clientAddr(r)
}

// sseEvent is an event as the stream writes it: its id, type, and its data on one line of JSON.
func sseEvent(id, event string, data map[string]any) []byte {
	line, _ := json.Marshal(data)
	var b strings.Builder
	if id != "" {
		b.WriteString("id: " + id + "\n")
	}
	b.WriteString("event: " + event + "\ndata: " + string(line) + "\n\n")
	return []byte(b.String())
}

// handleEvents is GET <base>/v1/events (SPEC.md § 18.1): a stream of Server-Sent Events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	since := q["since"]
	if since == "" {
		since = strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	}
	last, ready, p := s.eventStart(since)
	if p != nil {
		return p
	}
	flusher := http.NewResponseController(w)
	key := s.streamKey(r)
	h := s.events
	if !h.take(key) {
		return slowDown(time.Duration(h.opts.Heartbeat)*time.Second, fmt.Sprintf("At most %d event streams at once (SPEC.md § 18.4).", h.opts.Streams))
	}
	defer h.release(key)
	c := callerOf(r)
	hide := s.hideFor(r, c)

	head := w.Header()
	head.Set("Content-Type", "text/event-stream")
	head.Set("Cache-Control", "no-store")
	head.Set("X-Accel-Buffering", "no")
	head.Set("Connection", "close") // the end of a stream is the end of its connection
	head.Set("Vary", "Authorization, Lantern-Platform")
	_ = flusher.SetWriteDeadline(time.Time{}) // a server's write timeout is for answers, not for a stream
	w.WriteHeader(http.StatusOK)
	write := func(b []byte) bool {
		if _, err := w.Write(b); err != nil {
			return false
		}
		return flusher.Flush() == nil
	}
	if !write(append([]byte("retry: "+strconv.Itoa(h.opts.Retry*1000)+"\n\n"), sseEvent(ready, "ready", map[string]any{"schema": lantern.Schema})...)) {
		return nil
	}
	beat := time.Duration(h.opts.Heartbeat) * time.Second
	timer := time.NewTimer(beat)
	defer timer.Stop()
	ends := time.NewTimer(h.opts.Lifetime)
	defer ends.Stop()
	alive := func() bool {
		now, p := s.account(r)
		return p == nil && now.state != "frozen"
	}
	for {
		woken := h.wait() // before the events are read, so that none falls between
		select {
		case <-h.stopping:
			epoch, position := s.journalPoint()
			seq, _ := h.state()
			write(sseEvent(s.eventID(epoch, position, seq), "shutdown", map[string]any{"schema": lantern.Schema, "retry": h.opts.Retry}))
			return nil
		default:
		}
		if !alive() {
			return nil
		}
		var out []byte
		for _, e := range h.after(last) {
			last = e.seq
			if data, ok := canSee(c, platform, hide, e); ok {
				out = append(out, sseEvent(e.id, e.event, data)...)
			}
		}
		if len(out) > 0 {
			if !write(out) {
				return nil
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(beat)
		}
		select {
		case <-r.Context().Done():
			return nil
		case <-h.stopping:
		case <-woken:
		case <-ends.C:
			return nil
		case <-timer.C:
			if !alive() || !write([]byte(": heartbeat\n\n")) {
				return nil
			}
			timer.Reset(beat)
		}
	}
}

// handleLongPoll is GET <base>/v1/changes?since=&wait= (SPEC.md § 18.3): the changes, and the events after since that
// the stream would send this caller, once there is one or `wait` seconds have passed.
func (s *Server) handleLongPoll(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	wait, since := q["wait"], q["since"]
	seconds, err := strconv.Atoi(wait)
	if err != nil || seconds < 0 || since == "" || strings.TrimLeft(wait, "0123456789") != "" {
		return badRequest("wait is a number of seconds, from 0, with since (SPEC.md § 18.3).")
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	start, _, p := s.eventStart(since)
	if p != nil {
		return p
	}
	h := s.events
	// A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
	key := "p:" + s.streamKey(r)
	if !h.take(key) {
		return slowDown(time.Duration(h.opts.Heartbeat)*time.Second, fmt.Sprintf("At most %d event streams at once (SPEC.md § 18.4).", h.opts.Streams))
	}
	defer h.release(key)
	c := callerOf(r)
	hide := s.hideFor(r, c)
	deadline := time.NewTimer(time.Duration(min(seconds, h.opts.Wait)) * time.Second)
	defer deadline.Stop()
	var found []map[string]any
	var examined int64
	for {
		woken := h.wait()
		examined, _ = h.state()
		found = found[:0]
		for _, e := range h.after(start) {
			if e.seq > examined {
				break
			}
			if e.event == "ready" || e.event == "shutdown" {
				continue
			}
			if data, ok := canSee(c, platform, hide, e); ok {
				found = append(found, map[string]any{"id": e.id, "event": e.event, "data": data})
			}
		}
		if len(found) > 0 {
			break
		}
		stop := false
		select {
		case <-woken:
		case <-deadline.C:
			stop = true
		case <-h.stopping:
			stop = true
		case <-r.Context().Done():
			return nil
		}
		if stop {
			break
		}
	}
	epoch, position := s.journalPoint()
	added, removed := []lantern.App{}, []string{}
	if j := s.journal(); j != nil && s.allow(c, "changes") == nil {
		after, p := s.sincePosition("s", since, j)
		if p != nil {
			return p
		}
		apps, gone, err := j.AppChanges(r.Context(), after, platform)
		if err != nil {
			return s.fail(r, err)
		}
		hideApp, err := s.hider(r, c)
		if err != nil {
			return s.fail(r, err)
		}
		for _, a := range apps {
			if a.Platform == "web" {
				continue
			}
			if !strings.Contains(a.File, "/") {
				a.File = FilePath(s.base, a.File)
			}
			if !hideApp(a.Platform, a.TitleID) {
				added = append(added, a)
			}
		}
		if gone != nil {
			removed = gone
		}
	}
	events := make([]map[string]any, len(found))
	copy(events, found)
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"schema": lantern.Schema, "added": added, "removed": removed, "since": s.eventID(epoch, position, examined), "events": events,
	})
	return nil
}
