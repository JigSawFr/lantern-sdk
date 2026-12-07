// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Requests for games (SPEC.md § 11): an account asks its server for a game it does not have; its admin adds it, or
// declines it and says why.

// openRequestsLimit is the most open requests an account holds.
const openRequestsLimit = 1000

// StoredRequest is a request as a RequestStore keeps it.
type StoredRequest struct {
	ID, User, Platform, TitleID string
	Name                        string // the title's name when the library knows it
	Status                      string // open, done or declined
	Created, Updated            time.Time
	Reason                      string // an admin's words, on a declined request
}

func (r StoredRequest) doc(withUser bool) lantern.TitleRequest {
	doc := lantern.TitleRequest{ID: r.ID, Platform: r.Platform, TitleID: r.TitleID, Status: r.Status, Created: utc(r.Created),
		Updated: timePtr(r.Updated)}
	if r.Name != "" {
		doc.Name = ptr(r.Name)
	}
	if r.Reason != "" {
		doc.Reason = ptr(r.Reason)
	}
	if withUser {
		doc.User = ptr(r.User)
	}
	return doc
}

// RequestStore is where a server keeps the requests of its accounts: it keeps documents and applies none of the
// protocol's rules, which the server does under its own lock. MemoryRequests holds them in memory.
type RequestStore interface {
	// Requests are the requests of user, or of every account when user is empty, the oldest first.
	Requests(ctx context.Context, user string) ([]StoredRequest, error)
	Add(ctx context.Context, r StoredRequest) error
	// Remove removes the request of that id of user; nil when the account has none.
	Remove(ctx context.Context, user, id string) (*StoredRequest, error)
	// SetStatus changes a request's status, with a reason for a declined one; nil when there is none of that id.
	SetStatus(ctx context.Context, id, status, reason string, updated time.Time) (*StoredRequest, error)
	// Forget erases an account's requests (SPEC.md § 5.7).
	Forget(ctx context.Context, user string) error
}

// MemoryRequests is a RequestStore in memory.
type MemoryRequests struct {
	mu    sync.Mutex
	items []StoredRequest
}

// NewMemoryRequests is an empty store.
func NewMemoryRequests() *MemoryRequests { return &MemoryRequests{} }

// Requests implements RequestStore.
func (m *MemoryRequests) Requests(_ context.Context, user string) ([]StoredRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StoredRequest
	for _, r := range m.items {
		if user == "" || r.User == user {
			out = append(out, r)
		}
	}
	return out, nil
}

// Add implements RequestStore.
func (m *MemoryRequests) Add(_ context.Context, r StoredRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = append(m.items, r)
	return nil
}

// Remove implements RequestStore.
func (m *MemoryRequests) Remove(_ context.Context, user, id string) (*StoredRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.items, func(r StoredRequest) bool { return r.User == user && r.ID == id })
	if i < 0 {
		return nil, nil
	}
	gone := m.items[i]
	m.items = slices.Delete(m.items, i, i+1)
	return &gone, nil
}

// SetStatus implements RequestStore.
func (m *MemoryRequests) SetStatus(_ context.Context, id, status, reason string, updated time.Time) (*StoredRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.items, func(r StoredRequest) bool { return r.ID == id })
	if i < 0 {
		return nil, nil
	}
	m.items[i].Status, m.items[i].Reason, m.items[i].Updated = status, reason, updated.UTC()
	out := m.items[i]
	return &out, nil
}

// Forget implements RequestStore.
func (m *MemoryRequests) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = slices.DeleteFunc(m.items, func(r StoredRequest) bool { return r.User == user })
	return nil
}

// newestFirst orders requests newest first, the later added first among those of one second (SPEC.md § 11).
func newestFirst(found []StoredRequest) []StoredRequest {
	out := slices.Clone(found)
	slices.Reverse(out)
	slices.SortStableFunc(out, func(a, b StoredRequest) int { return b.Created.Compare(a.Created) })
	return out
}

// titleName is a title's name, from the library's titles, else its apps.
func (s *Server) titleName(r *http.Request, platform, titleID string) string {
	if source := s.titleSource(); source != nil {
		if titles, err := source.Titles(r.Context(), nil); err == nil {
			for _, t := range titles {
				if t.Platform == platform && t.TitleID == titleID {
					return t.Name
				}
			}
		}
	}
	if apps, err := s.apps(r); err == nil {
		for _, a := range apps {
			if a.Platform == platform && a.TitleID == titleID && a.Name != nil {
				return *a.Name
			}
		}
	}
	return ""
}

// settleRequests marks done the open requests of a title that has arrived in the library (SPEC.md § 11): the
// server sees it. Called under the requests' lock.
func (s *Server) settleRequests(r *http.Request) error {
	open, err := s.requests.Requests(r.Context(), "")
	if err != nil {
		return err
	}
	open = slices.DeleteFunc(open, func(q StoredRequest) bool { return q.Status != "open" })
	if len(open) == 0 {
		return nil
	}
	apps, err := s.apps(r)
	if err != nil {
		return err
	}
	have := map[[2]string]bool{}
	for _, a := range apps {
		have[[2]string{a.Platform, a.TitleID}] = true
	}
	for _, q := range open {
		if have[[2]string{q.Platform, q.TitleID}] {
			done, err := s.requests.SetStatus(r.Context(), q.ID, "done", "", s.now())
			if err != nil {
				return err
			}
			if done != nil {
				s.requestEvent(*done, false)
			}
		}
	}
	return nil
}

// requestEvent tells the streams that a request changed (SPEC.md § 18.2): its status, or that it was withdrawn.
func (s *Server) requestEvent(q StoredRequest, withdrawn bool) {
	data := map[string]any{"schema": lantern.Schema, "id": q.ID, "platform": q.Platform, "title_id": q.TitleID}
	if withdrawn {
		data["deleted"] = true
	} else {
		data["status"] = q.Status
	}
	s.emit("request", data, q.User, q.Platform, q.TitleID)
}

// titleIDOK is whether id is a title id of the platform, in its form (Annex A).
func titleIDOK(platform, id string) bool {
	if !lantern.CoreIDPattern.MatchString(id) {
		return false
	}
	prof := lantern.ProfileOf(platform)
	return prof == nil || prof.TitleID == nil || prof.TitleID.MatchString(id)
}

// handleRequests is GET and POST <base>/v1/requests (SPEC.md § 11).
func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) *Problem {
	owner := callerOf(r).name
	if r.Method != http.MethodPost {
		q, p := query(r)
		if p != nil {
			return p
		}
		platform, p := platformOf(r, q, false)
		if p != nil {
			return p
		}
		s.requestsMu.Lock()
		err := s.settleRequests(r)
		var mine []StoredRequest
		if err == nil {
			mine, err = s.requests.Requests(r.Context(), owner)
		}
		s.requestsMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
		docs := []lantern.TitleRequest{}
		for _, q := range newestFirst(mine) {
			if platform == "" || q.Platform == platform {
				docs = append(docs, q.doc(false))
			}
		}
		s.writeJSON(w, r, http.StatusOK, lantern.TitleRequests{Schema: lantern.Schema, Requests: docs})
		return nil
	}
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.RequestCreate](r, "A request is {schema, platform?, title_id}.")
	if p != nil {
		return p
	}
	platform := ""
	if doc.Platform != nil {
		platform = *doc.Platform
	} else if platform, p = platformOf(r, nil, true); p != nil {
		return p
	}
	if !lantern.IsPlatform(platform) || platform == "web" {
		return badRequest("platform is a platform's name (SPEC.md § 4.3).")
	}
	if !titleIDOK(platform, doc.TitleID) {
		return badRequest("title_id is not a title id of " + platform + ".")
	}
	s.requestsMu.Lock()
	defer s.requestsMu.Unlock()
	if err := s.settleRequests(r); err != nil {
		return s.fail(r, err)
	}
	mine, err := s.requests.Requests(r.Context(), owner)
	if err != nil {
		return s.fail(r, err)
	}
	opened := 0
	for _, q := range mine {
		if q.Status != "open" {
			continue
		}
		if q.Platform == platform && q.TitleID == doc.TitleID {
			out := q.doc(false)
			out.Schema = ptr(int64(lantern.Schema))
			s.writeJSON(w, r, http.StatusOK, out)
			return nil
		}
		opened++
	}
	if opened >= openRequestsLimit {
		return slowDown(time.Hour, "At most 1000 open requests per account.")
	}
	made := StoredRequest{ID: randomID("r_", 9), User: owner, Platform: platform, TitleID: doc.TitleID, Status: "open",
		Created: s.now().UTC(), Name: s.titleName(r, platform, doc.TitleID)}
	if err := s.requests.Add(r.Context(), made); err != nil {
		return s.fail(r, err)
	}
	s.requestEvent(made, false)
	out := made.doc(false)
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, out)
	return nil
}

// handleRequestDelete is DELETE <base>/v1/requests/{id}: the account withdraws its own request (L-11-2).
func (s *Server) handleRequestDelete(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	s.requestsMu.Lock()
	gone, err := s.requests.Remove(r.Context(), callerOf(r).name, argsOf(r)[0])
	s.requestsMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	if gone == nil {
		return NotFound("No such request of this account.")
	}
	s.requestEvent(*gone, true)
	return noContent(w, r)
}

// handleAdminRequests is GET <base>/v1/admin/requests?status=&user=&platform= (SPEC.md § 11, § 5.7).
func (s *Server) handleAdminRequests(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	status, user := q["status"], q["user"]
	if status != "" && status != "open" && status != "done" && status != "declined" {
		return badRequest("status is open, done or declined.")
	}
	if user != "" && !AccountName.MatchString(user) {
		return badRequest("user is an account's name.")
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	s.requestsMu.Lock()
	err := s.settleRequests(r)
	var all []StoredRequest
	if err == nil {
		all, err = s.requests.Requests(r.Context(), user)
	}
	s.requestsMu.Unlock()
	if err != nil {
		return s.fail(r, err)
	}
	docs := []lantern.TitleRequest{}
	for _, found := range newestFirst(all) {
		if (status == "" || found.Status == status) && (platform == "" || found.Platform == platform) {
			docs = append(docs, found.doc(true))
		}
	}
	// A page is newest first: the key counts back from the time.
	pg, p := adminPage(s, r, docs, func(d lantern.TitleRequest) sortKey { return sortKey{-epoch(&d.Created), d.ID} },
		scope("admin-requests", status, user, platform))
	if p != nil {
		return p
	}
	total := int64(pg.total)
	out := lantern.AdminRequests{Schema: ptr(int64(lantern.Schema)), Items: orEmpty(pg.items), Total: &total}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleAdminRequest is POST <base>/v1/admin/requests/{id} (SPEC.md § 11, L-11-4): decline, with a reason, or done.
func (s *Server) handleAdminRequest(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	doc, p := adminDocument[lantern.AdminRequestDecision](r, "A decision is {schema, decision, reason?}.")
	if p != nil {
		return p
	}
	if (doc.Decision != "decline" && doc.Decision != "done") || (doc.Reason != nil && doc.Decision != "decline") {
		return badRequest("decision is decline (with a reason, if any) or done; a reason goes with decline only.")
	}
	reason := ""
	if doc.Reason != nil {
		if reason = *doc.Reason; len(reason) < 1 || len(reason) > 512 {
			return badRequest("reason is 1 to 512 bytes.")
		}
	}
	status := map[string]string{"decline": "declined", "done": "done"}[doc.Decision]
	id := argsOf(r)[0]
	s.requestsMu.Lock()
	defer s.requestsMu.Unlock()
	if err := s.settleRequests(r); err != nil {
		return s.fail(r, err)
	}
	all, err := s.requests.Requests(r.Context(), "")
	if err != nil {
		return s.fail(r, err)
	}
	i := slices.IndexFunc(all, func(q StoredRequest) bool { return q.ID == id })
	if i < 0 {
		return NotFound("No such request.")
	}
	if all[i].Status != "open" {
		return NewProblem(409, "conflict", "The request is "+all[i].Status+": it is final.")
	}
	after, err := s.requests.SetStatus(r.Context(), id, status, reason, s.now())
	if err != nil {
		return s.fail(r, err)
	}
	if after == nil {
		return NotFound("No such request.")
	}
	s.requestEvent(*after, false)
	out := after.doc(true)
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}
