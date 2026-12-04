// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/schema"
)

// Sync (SPEC.md § 20): a user's wishes, and what each of their devices has installed, kept by their server so that every
// device of theirs sees them, with the scopes `sync.read` and `sync.write`.

// DefaultSyncItems is `limits.sync_items` for a MemorySync made without a limit.
const DefaultSyncItems = 10000

var deviceIDForm = regexp.MustCompile(`^d_[0-9a-f]{16}$`)

// SyncMergeOptions are what a write is made with.
type SyncMergeOptions struct {
	// IfMatch is the request's If-Match: the whole write is made if it is `"<generation>-<rev>"` of the collection now,
	// and refused (412 `precondition_failed`) otherwise. Empty for none.
	IfMatch string
	// Now is the server's time, and Skew its auth.skew in seconds: an `updated` more than Skew ahead is taken as Now.
	Now  time.Time
	Skew int64
}

// SyncStore is where a server keeps each account's sync data (SPEC.md § 20): the collections, merged item by item by
// § 20.4's rule (lantern.SyncMerge), with their revisions, the deletions kept 30 days at least (§ 20.5), and a
// `generation` that changes only when the data is deleted. A store applies the protocol's rules to the data it keeps, atomically
// per call, and answers a refusal with a *Problem (NewProblem). MemorySync holds them in memory.
type SyncStore interface {
	// Limit is `limits.sync_items`: how many items a collection holds at most (SPEC.md § 20.5).
	Limit() int
	// Overview is the account's generation, and each collection's revision and live items.
	Overview(ctx context.Context, user string) (generation string, collections map[string]lantern.SyncSummary, err error)
	// Read is the collection: with since, every item changed after that revision, deletions included (a 410 `gone` when
	// the deletions that far back are gone, a 400 for a revision never given); without, every live item.
	Read(ctx context.Context, user, collection string, since *int64) (generation string, rev int64, items []lantern.SyncItem, err error)
	// Merge merges the items sent and answers each as the store then keeps it. 409 `conflict` for another generation,
	// 412 `precondition_failed` for an IfMatch that is not the collection's, 413 `too_large` beyond Limit.
	Merge(ctx context.Context, user, collection, generation string, items []lantern.SyncItem, opts SyncMergeOptions) (newGeneration string, rev int64, out []lantern.SyncItem, err error)
	// Erase erases a collection, or every one when collection is empty, deletions included, and gives the account a new
	// generation (SPEC.md § 20.5).
	Erase(ctx context.Context, user, collection string) (generation string, err error)
	// Forget erases an account's sync data: the account is being deleted (L-20.5-3).
	Forget(ctx context.Context, user string) error
}

// MemorySync is a SyncStore in memory.
type MemorySync struct {
	mu        sync.Mutex
	limit     int
	retention time.Duration
	now       func() time.Time
	accounts  map[string]*syncAccount
}

type syncAccount struct {
	generation  string
	collections map[string]*syncCollection
}

type syncCollection struct {
	rev   int64
	floor int64 // the revision below which deletions were dropped
	items map[string]syncKept
}

type syncKept struct {
	item lantern.SyncItem
	kept time.Time
}

// NewMemorySync is an empty store of limit items a collection (DefaultSyncItems when 0).
func NewMemorySync(limit int) *MemorySync {
	if limit <= 0 {
		limit = DefaultSyncItems
	}
	return &MemorySync{limit: limit, retention: time.Duration(lantern.SyncTombstoneDays) * 24 * time.Hour, now: time.Now,
		accounts: map[string]*syncAccount{}}
}

// SetRetention sets how long a deletion is kept (30 days, the least SPEC.md § 20.5 allows, by default); for tests.
func (m *MemorySync) SetRetention(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retention = d
}

func newGeneration() string {
	raw := make([]byte, 9)
	if _, err := rand.Read(raw); err != nil {
		panic("lantern: no randomness: " + err.Error())
	}
	return "g_" + base64.RawURLEncoding.EncodeToString(raw)
}

// Limit implements SyncStore.
func (m *MemorySync) Limit() int { return m.limit }

func (m *MemorySync) account(user string) *syncAccount {
	a := m.accounts[user]
	if a == nil {
		a = &syncAccount{generation: newGeneration(), collections: map[string]*syncCollection{}}
		m.accounts[user] = a
	}
	return a
}

// collection is the account's collection, its old deletions dropped.
func (m *MemorySync) collection(user, name string) (*syncAccount, *syncCollection) {
	a := m.account(user)
	c := a.collections[name]
	if c == nil {
		c = &syncCollection{items: map[string]syncKept{}}
		a.collections[name] = c
	}
	limit := m.now().Add(-m.retention)
	for key, k := range c.items {
		if k.item.IsDeleted() && k.kept.Before(limit) {
			c.floor = max(c.floor, derefRev(k.item))
			delete(c.items, key)
		}
	}
	return a, c
}

func derefRev(i lantern.SyncItem) int64 {
	if i.Rev == nil {
		return 0
	}
	return *i.Rev
}

// Overview implements SyncStore.
func (m *MemorySync) Overview(_ context.Context, user string) (string, map[string]lantern.SyncSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]lantern.SyncSummary{}
	for _, name := range lantern.SyncCollections {
		_, c := m.collection(user, name)
		live := 0
		for _, k := range c.items {
			if !k.item.IsDeleted() {
				live++
			}
		}
		out[name] = lantern.SyncSummary{Rev: c.rev, Items: int64(live)}
	}
	return m.account(user).generation, out, nil
}

// Read implements SyncStore.
func (m *MemorySync) Read(_ context.Context, user, name string, since *int64) (string, int64, []lantern.SyncItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, c := m.collection(user, name)
	var items []lantern.SyncItem
	switch {
	case since == nil:
		for _, k := range c.items {
			if !k.item.IsDeleted() {
				items = append(items, k.item)
			}
		}
	case *since > c.rev:
		return "", 0, nil, badRequest("This revision was never given: read the collection whole.")
	case *since < c.floor:
		return "", 0, nil, Gone("Its deletions are gone: read the collection whole.")
	default:
		for _, k := range c.items {
			if derefRev(k.item) > *since {
				items = append(items, k.item)
			}
		}
	}
	return a.generation, c.rev, items, nil
}

// Merge implements SyncStore.
func (m *MemorySync) Merge(_ context.Context, user, name, generation string, items []lantern.SyncItem, opts SyncMergeOptions) (string, int64, []lantern.SyncItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, c := m.collection(user, name)
	if generation != a.generation {
		return "", 0, nil, NewProblem(409, "conflict", "This sync data was deleted since: ask the user again (SPEC.md § 20.3).")
	}
	if opts.IfMatch != "" && strings.TrimSpace(opts.IfMatch) != lantern.IfMatch(a.generation, c.rev) {
		p := NewProblem(412, "precondition_failed", "The collection changed since it was read: read it again.")
		p.Title = "Precondition failed"
		return "", 0, nil, p
	}
	fresh := 0
	for _, i := range items {
		if _, there := c.items[i.Key]; !there {
			fresh++
		}
	}
	if len(c.items)+fresh > m.limit {
		return "", 0, nil, NewProblem(413, "too_large", "A collection holds "+strconv.Itoa(m.limit)+" items at most here.")
	}
	out := make([]lantern.SyncItem, 0, len(items))
	for _, sent := range items {
		var have *lantern.SyncItem
		if k, there := c.items[sent.Key]; there {
			have = &k.item
		}
		kept, replaced, err := lantern.SyncMerge(have, sent, opts.Now.UnixMilli(), opts.Skew)
		if err != nil {
			return "", 0, nil, badRequest("updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.")
		}
		if replaced {
			c.rev++
			rev := c.rev
			kept.Rev = &rev
			c.items[sent.Key] = syncKept{kept, opts.Now}
		}
		out = append(out, kept)
	}
	return a.generation, c.rev, out, nil
}

// Erase implements SyncStore.
func (m *MemorySync) Erase(_ context.Context, user, name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.account(user)
	if name == "" {
		clear(a.collections)
	} else {
		delete(a.collections, name)
	}
	a.generation = newGeneration()
	return a.generation, nil
}

// Forget implements SyncStore.
func (m *MemorySync) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.accounts, user)
	return nil
}

func syncCollectionName(name string) (string, *Problem) {
	if !slices.Contains(lantern.SyncCollections, name) {
		return "", NotFound("No such collection: " + strings.Join(lantern.SyncCollections, ", ") + ".")
	}
	return name, nil
}

func (s *Server) syncEvent(user, collection string, rev int64) {
	s.emit("sync", map[string]any{"schema": lantern.Schema, "collection": collection, "rev": rev}, user, "", "")
}

// handleSyncOverview is GET <base>/v1/sync (SPEC.md § 20.3).
func (s *Server) handleSyncOverview(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	c := callerOf(r)
	generation, collections, err := s.sync.Overview(r.Context(), c.name)
	if err != nil {
		return s.fail(r, err)
	}
	doc := lantern.Sync{Schema: lantern.Schema, Generation: generation, Collections: collections}
	if deviceIDForm.MatchString(c.deviceID) {
		doc.Device = ptr(c.deviceID)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// handleSyncErase is DELETE <base>/v1/sync, and DELETE <base>/v1/sync/{collection} (SPEC.md § 20.5): the data goes at once
// and the account gets a new generation.
func (s *Server) handleSyncErase(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	name := ""
	if args := argsOf(r); len(args) > 0 {
		var p *Problem
		if name, p = syncCollectionName(args[0]); p != nil {
			return p
		}
	}
	user := callerOf(r).name
	if _, err := s.sync.Erase(r.Context(), user, name); err != nil {
		return s.fail(r, err)
	}
	for _, each := range lantern.SyncCollections {
		if name == "" || name == each {
			s.syncEvent(user, each, 0)
		}
	}
	return noContent(w, r)
}

// handleSyncRead is GET <base>/v1/sync/{collection}?since=&page_size=&cursor= (SPEC.md § 20.3).
func (s *Server) handleSyncRead(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	name, p := syncCollectionName(argsOf(r)[0])
	if p != nil {
		return p
	}
	var since *int64
	if text, asked := q["since"]; asked {
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil || n < 0 || strings.TrimLeft(text, "0123456789") != "" {
			return badRequest("since is a revision, an integer.")
		}
		since = &n
	}
	size, p := pageSize(q["page_size"], s.size, s.limit)
	if p != nil {
		return p
	}
	user := callerOf(r).name
	generation, rev, items, err := s.sync.Read(r.Context(), user, name, since)
	if err != nil {
		return s.fail(r, err)
	}
	key := func(i lantern.SyncItem) sortKey {
		if since != nil {
			return sortKey{derefRev(i), i.Key}
		}
		return sortKey{i.Key}
	}
	var sinceKey any = "-"
	if since != nil {
		sinceKey = *since
	}
	pg, p := paginate(s.cursors, items, key, size, q["cursor"], scope("sync", user, name, sinceKey, generation))
	if p != nil {
		return p
	}
	doc := lantern.SyncCollection{Schema: lantern.Schema, Collection: name, Generation: generation, Rev: rev, Items: orEmpty(pg.items),
		Nulls: map[string]bool{"next": pg.next == ""}}
	if pg.next != "" {
		doc.Next = &pg.next
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

// syncItem reads an item sent, of its collection's form (SPEC.md § 20.2, § 20.4, L-20.4-6); 403 for another device's
// item of `installed` (L-20.4-5).
func syncItem(c *caller, collection string, raw any) (lantern.SyncItem, *Problem) {
	obj, _ := raw.(map[string]any)
	key, isString := obj["key"].(string)
	if obj == nil || !isString {
		return lantern.SyncItem{}, badRequest("An item is {key, value, updated} or {key, deleted: true, updated} (SPEC.md § 20.2).")
	}
	if _, hasRev := obj["rev"]; hasRev {
		return lantern.SyncItem{}, badRequest("An item sent has no rev: the server gives it.")
	}
	updated, _ := obj["updated"].(string)
	if _, ok := lantern.ParseSyncTime(updated); !ok {
		return lantern.SyncItem{}, badRequest("updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.")
	}
	value, hasValue := obj["value"]
	deleted, hasDeleted := obj["deleted"]
	if hasValue == hasDeleted || (hasDeleted && deleted != true) {
		return lantern.SyncItem{}, badRequest("An item has a value, or deleted: true, not both.")
	}
	switch collection {
	case "wishes":
		platform, titleID, _ := strings.Cut(key, "/")
		if !lantern.PlatformPattern.MatchString(platform) || !lantern.CoreIDPattern.MatchString(titleID) {
			return lantern.SyncItem{}, badRequest("A wish's key is <platform>/<title_id> (SPEC.md § 20.2).")
		}
		if hasValue {
			doc, ok := value.(map[string]any)
			if !ok || doc["platform"] != platform || doc["title_id"] != titleID || syncProblems("wish", value) {
				return lantern.SyncItem{}, badRequest("A wish is {platform, title_id, name?, note?}, those of its key.")
			}
		}
	case "installed":
		if !deviceIDForm.MatchString(key) {
			return lantern.SyncItem{}, badRequest("An item of installed is keyed by its device's id, d_….")
		}
		if hasValue && syncProblems("installed", value) {
			return lantern.SyncItem{}, badRequest("installed is {device, platform, apps: [{app_id, version_code}], homebrew: [{id, build}]} (SPEC.md § 20.2).")
		}
		if key != c.deviceID {
			return lantern.SyncItem{}, NewProblem(403, "forbidden", "A device writes its own item of installed only (SPEC.md § 20.4).")
		}
	}
	item := lantern.SyncItem{Key: key, Updated: updated}
	if hasDeleted {
		item.Deleted = ptr(true)
	} else {
		item.Value = value
	}
	return item, nil
}

func syncProblems(definition string, value any) bool {
	problems, err := schema.Definition(definition, value)
	return err != nil || len(problems) > 0
}

// handleSyncWrite is PATCH <base>/v1/sync/{collection} (SPEC.md § 20.4).
func (s *Server) handleSyncWrite(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	name, p := syncCollectionName(argsOf(r)[0])
	if p != nil {
		return p
	}
	raw, p := document(r)
	if p != nil {
		return p
	}
	generation, isString := raw["generation"].(string)
	list, isList := raw["items"].([]any)
	if !isString || !isList || len(list) < 1 || len(list) > lantern.SyncWriteLimit {
		return badRequest("A write is {schema, generation, items}, 1 to " + strconv.Itoa(lantern.SyncWriteLimit) + " items.")
	}
	c := callerOf(r)
	items := make([]lantern.SyncItem, 0, len(list))
	seen := map[string]bool{}
	for _, each := range list {
		item, p := syncItem(c, name, each)
		if p != nil {
			return p
		}
		if seen[item.Key] {
			return badRequest("An item's key twice in one write.")
		}
		seen[item.Key] = true
		items = append(items, item)
	}
	_, summary, err := s.sync.Overview(r.Context(), c.name)
	if err != nil {
		return s.fail(r, err)
	}
	before := summary[name].Rev
	generation, rev, out, err := s.sync.Merge(r.Context(), c.name, name, generation, items,
		SyncMergeOptions{IfMatch: r.Header.Get("If-Match"), Now: s.now(), Skew: int64(s.skew / time.Second)})
	if err != nil {
		return s.fail(r, err)
	}
	if rev != before {
		s.syncEvent(c.name, name, rev)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, lantern.SyncCollection{Schema: lantern.Schema, Collection: name, Generation: generation, Rev: rev,
		Items: out})
	return nil
}

// handleSyncWriteOrErase is PATCH and DELETE <base>/v1/sync/{collection}.
func (s *Server) handleSyncWriteOrErase(w http.ResponseWriter, r *http.Request) *Problem {
	if r.Method == http.MethodDelete {
		return s.handleSyncErase(w, r)
	}
	return s.handleSyncWrite(w, r)
}
