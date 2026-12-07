// SPDX-License-Identifier: MIT

package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The administration API (SPEC.md § 5.7): accounts, devices, pairings that wait, invitations, and the requests of
// every account (§ 11). Every route needs the scope `admin`.

const (
	invitationDays   = 30
	invitationsLimit = 1000
	timeLayout       = "2006-01-02T15:04:05Z"
)

// utc is a time as the protocol writes it (SPEC.md § 2.3).
func utc(t time.Time) string { return t.UTC().Format(timeLayout) }

func timePtr(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := utc(t)
	return &s
}

// keyFingerprint is a device key's short fingerprint (SPEC.md § 5.3), empty for none.
func keyFingerprint(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	sum := sha256.Sum256(key)
	short, _ := lantern.ShortFingerprint(hex.EncodeToString(sum[:]))
	return short
}

// scopesOf reads scopes a document names: some of the scopes this package knows, each once.
func scopesOf(values []string, what string) ([]string, *Problem) {
	for i, v := range values {
		if !slices.Contains(Scopes, v) || slices.Contains(values[:i], v) {
			return nil, badRequest(what + " is a list of scopes, each once: " + strings.Join(Scopes, ", ") + ".")
		}
	}
	return OrderedScopes(values), nil
}

// capProblem is why cap is not a rating cap (SPEC.md § 5.6): nil when it is one.
func capProblem(cap *lantern.RatingCap) *Problem {
	if cap == nil {
		return nil
	}
	fail := func(why string) *Problem { return badRequest(why + " (SPEC.md § 5.6).") }
	if cap.Age != nil {
		if cap.System != nil || cap.Rating != nil {
			return fail("a rating cap is an age, or a rating of one system, not both")
		}
		if *cap.Age < 0 || *cap.Age > 99 {
			return fail("a rating cap's age is 0 to 99")
		}
	} else if cap.System == nil || cap.Rating == nil {
		return fail("a rating cap is an age, or a system and its rating")
	} else if _, ok := lantern.RatingAge(*cap.System, *cap.Rating); !ok {
		return fail("a rating cap's rating is one of its system's table")
	}
	if cap.Unrated != nil && *cap.Unrated != "show" && *cap.Unrated != "hide" {
		return fail("unrated is show or hide")
	}
	return nil
}

// adminDocument reads the body of a request that decides something, as a typed document.
func adminDocument[T any, PT interface {
	*T
	UnmarshalJSON([]byte) error
}](r *http.Request, shape string) (*T, *Problem) {
	raw, p := document(r)
	if p != nil {
		return nil, p
	}
	canonical, err := lantern.Canonical(raw)
	var doc T
	if err != nil || PT(&doc).UnmarshalJSON(canonical) != nil {
		return nil, badRequest(shape)
	}
	return &doc, nil
}

// adminPage is the page of a list of the administration API (SPEC.md § 5.7, § 6.2).
func adminPage[T any](s *Server, r *http.Request, items []T, key func(T) sortKey, scopeID string) (page[T], *Problem) {
	q, p := query(r)
	if p != nil {
		return page[T]{}, p
	}
	size, p := pageSize(q["page_size"], s.size, s.limit)
	if p != nil {
		return page[T]{}, p
	}
	return paginate(s.cursors, items, key, size, q["cursor"], scopeID)
}

func (s *Server) admin() AccountAdmin {
	a, _ := s.accounts.(AccountAdmin)
	return a
}

func (s *Server) userDoc(r *http.Request, u User) (lantern.AdminUser, error) {
	devices, err := s.accounts.Devices(r.Context(), u.Name)
	if err != nil {
		return lantern.AdminUser{}, err
	}
	count := int64(len(devices))
	state := u.State
	if state != "frozen" {
		state = "active"
	}
	scopes := u.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return lantern.AdminUser{Name: u.Name, State: state, Scopes: scopes, Devices: &count, Created: timePtr(u.Created)}, nil
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) *Problem {
	admin := s.admin()
	if r.Method == http.MethodPost {
		return s.createUser(w, r)
	}
	users, err := admin.Users(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	docs := make([]lantern.AdminUser, 0, len(users))
	for _, u := range users {
		doc, err := s.userDoc(r, u)
		if err != nil {
			return s.fail(r, err)
		}
		docs = append(docs, doc)
	}
	pg, p := adminPage(s, r, docs, func(u lantern.AdminUser) sortKey { return sortKey{u.Name} }, scope("admin-users"))
	if p != nil {
		return p
	}
	total := int64(pg.total)
	out := lantern.AdminUsers{Schema: ptr(int64(lantern.Schema)), Items: orEmpty(pg.items), Total: &total}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

func ptr[T any](v T) *T { return &v }

func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) *Problem {
	raw, p := document(r)
	if p != nil {
		return p
	}
	if _, has := raw["password"]; has {
		return badRequest("An account made here has no password (SPEC.md § 5.7).")
	}
	canonical, err := lantern.Canonical(raw)
	var doc lantern.AdminUserCreate
	if err != nil || doc.UnmarshalJSON(canonical) != nil {
		return badRequest("An account is {schema, name, scopes, state?}.")
	}
	state := "active"
	if doc.State != nil {
		state = *doc.State
	}
	if !AccountName.MatchString(doc.Name) || (state != "active" && state != "frozen") {
		return badRequest("name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.")
	}
	scopes, p := scopesOf(doc.Scopes, "scopes")
	if p != nil {
		return p
	}
	user := User{Name: doc.Name, Scopes: scopes, State: state}
	switch err := s.admin().CreateUser(r.Context(), user); {
	case err == nil:
	case errors.Is(err, ErrAccountExists):
		return NewProblem(409, "conflict", "An account of this name exists.")
	default:
		return s.fail(r, err)
	}
	made, err := s.accounts.User(r.Context(), doc.Name)
	if err != nil || made == nil {
		return s.fail(r, err)
	}
	out, err := s.userDoc(r, *made)
	if err != nil {
		return s.fail(r, err)
	}
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, out)
	return nil
}

func (s *Server) handleAdminUser(w http.ResponseWriter, r *http.Request) *Problem {
	name := argsOf(r)[0]
	if r.Method == http.MethodDelete {
		return s.deleteUser(w, r, name)
	}
	doc, p := adminDocument[lantern.AdminUserUpdate](r, "A change is {schema, state?, scopes?}.")
	if p != nil {
		return p
	}
	if doc.State == nil && doc.Scopes == nil {
		return badRequest("Give state (active or frozen), scopes, or both.")
	}
	state := ""
	if doc.State != nil {
		if state = *doc.State; state != "active" && state != "frozen" {
			return badRequest("state is active or frozen.")
		}
	}
	var scopes []string
	if doc.Scopes != nil {
		if scopes, p = scopesOf(doc.Scopes, "scopes"); p != nil {
			return p
		}
	}
	user, err := s.admin().UpdateUser(r.Context(), name, state, scopes)
	if err != nil {
		return s.fail(r, err)
	}
	if user == nil {
		return NotFound("No such account.")
	}
	s.wakeStreams() // a frozen account's streams end (L-18.1-8)
	out, err := s.userDoc(r, *user)
	if err != nil {
		return s.fail(r, err)
	}
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// deleteUser is DELETE <base>/v1/admin/users/{name}?confirm=<name> (SPEC.md § 5.7): the account, its devices,
// invitations, pairings waiting, save backups and requests go at once (L-5.7-7).
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, name string) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	user, err := s.accounts.User(r.Context(), name)
	if err != nil {
		return s.fail(r, err)
	}
	if user == nil { // gone, or half deleted: what is left of it goes, and the answer stays 404
		return s.DeleteAccount(r, name)
	}
	if q["confirm"] != name {
		return badRequest("confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).")
	}
	if name == callerOf(r).name {
		return NewProblem(409, "conflict", "An admin does not delete the account they use.")
	}
	if p := s.DeleteAccount(r, name); p != nil {
		return p
	}
	return noContent(w, r)
}

// DeleteAccount deletes an account and what is kept for it (SPEC.md § 5.7, L-5.7-7): its devices, invitations,
// pairings approved and not yet collected, save backups and requests. For an application's own pages; the
// administration API's DELETE does the same after its checks. A *Problem 404 for an unknown account, 409 for one
// the store will not delete.
func (s *Server) DeleteAccount(r *http.Request, name string) *Problem {
	admin := s.admin()
	if admin == nil {
		return NewProblem(409, "conflict", "This server's accounts cannot be deleted here.")
	}
	ctx := r.Context()
	// What is kept for the account goes even when the account is already gone: a delete that failed half way
	// finishes at its retry. An account the store keeps loses nothing.
	ok, err := admin.DeleteUser(ctx, name)
	switch {
	case errors.Is(err, ErrAccountKept):
		return NewProblem(409, "conflict", "This account is defined by the server's configuration: it is not deleted here.")
	case err != nil:
		return s.fail(r, err)
	}
	s.desk.ForgetUser(name)
	s.wakeStreams() // its streams end (L-18.1-8)
	if s.sync != nil {
		if err := s.sync.Forget(ctx, name); err != nil {
			return s.fail(r, err)
		}
	}
	if s.saves != nil {
		s.savesMu.Lock()
		err := s.saves.Forget(ctx, name)
		s.savesMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
	}
	if s.requests != nil {
		s.requestsMu.Lock()
		err := s.requests.Forget(ctx, name)
		s.requestsMu.Unlock()
		if err != nil {
			return s.fail(r, err)
		}
	}
	if !ok {
		return NotFound("No such account.")
	}
	return nil
}

func (s *Server) handleAdminDevices(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	user := q["user"]
	if user != "" && !AccountName.MatchString(user) {
		return badRequest("user is an account's name.")
	}
	devices, err := s.accounts.Devices(r.Context(), user)
	if err != nil {
		return s.fail(r, err)
	}
	docs := make([]lantern.AdminDevice, 0, len(devices))
	for _, d := range devices {
		doc := lantern.AdminDevice{ID: d.ID, User: d.User, Device: d.Name, Scopes: orEmpty(d.Scopes), Created: utc(d.Created),
			Expires: timePtr(d.Expires), Bound: d.Bound(), RatingCap: d.RatingCap}
		if d.Bound() {
			doc.Key = ptr(keyFingerprint(d.Key))
		}
		if d.Invitation != "" {
			doc.Invitation = ptr(d.Invitation)
		}
		docs = append(docs, doc)
	}
	pg, p := adminPage(s, r, docs, func(d lantern.AdminDevice) sortKey { return sortKey{d.User, d.Created, d.ID} },
		scope("admin-devices", user))
	if p != nil {
		return p
	}
	total := int64(pg.total)
	out := lantern.AdminDevices{Schema: ptr(int64(lantern.Schema)), Items: orEmpty(pg.items), Total: &total}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleAdminDevice is DELETE <base>/v1/admin/devices/{id}: the device's token stops working at once (L-5.7-3).
func (s *Server) handleAdminDevice(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	revoked, err := s.accounts.Revoke(r.Context(), argsOf(r)[0])
	if err != nil {
		return s.fail(r, err)
	}
	if !revoked {
		return NotFound("No such device.")
	}
	s.wakeStreams() // its streams end (L-18.1-8)
	return noContent(w, r)
}

func (s *Server) handleAdminPairings(w http.ResponseWriter, r *http.Request) *Problem {
	waiting := s.desk.Waiting()
	docs := make([]lantern.AdminPairing, 0, len(waiting))
	for _, e := range waiting {
		doc := lantern.AdminPairing{ID: e.ID, Code: e.Code, Device: e.Device, Scopes: orEmpty(e.Scopes), Created: ptr(utc(e.Created)),
			Expires: utc(e.Expires)}
		if e.Fingerprint != "" {
			doc.Key = ptr(e.Fingerprint)
		}
		docs = append(docs, doc)
	}
	pg, p := adminPage(s, r, docs, func(d lantern.AdminPairing) sortKey { return sortKey{deref(d.Created), d.ID} }, scope("admin-pairings"))
	if p != nil {
		return p
	}
	total := int64(pg.total)
	out := lantern.AdminPairings{Schema: ptr(int64(lantern.Schema)), Items: orEmpty(pg.items), Total: &total}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

// handleAdminPairing is POST <base>/v1/admin/pairings/{id}: approve or refuse (SPEC.md § 5.7, L-5.7-4).
func (s *Server) handleAdminPairing(w http.ResponseWriter, r *http.Request) *Problem {
	doc, p := adminDocument[lantern.AdminPairingDecision](r, "A decision is {schema, decision, user?, scopes?, rating_cap?}.")
	if p != nil {
		return p
	}
	id := argsOf(r)[0]
	switch doc.Decision {
	case "refuse":
		if err := s.desk.RefuseID(id); err != nil {
			if errors.Is(err, ErrNoPairing) {
				return NotFound("No such pairing waiting: approved, refused or expired.")
			}
			return s.fail(r, err)
		}
		return noContent(w, r)
	case "approve":
	default:
		return badRequest("decision is approve or refuse.")
	}
	name := callerOf(r).name
	if doc.User != nil {
		name = *doc.User
	}
	account, err := s.accounts.User(r.Context(), name)
	if err != nil {
		return s.fail(r, err)
	}
	if account == nil {
		return badRequest("No account named " + lantern.Clip(name, 64) + ".")
	}
	var scopes []string
	if doc.Scopes != nil {
		if scopes, p = scopesOf(doc.Scopes, "scopes"); p != nil {
			return p
		}
	}
	if p := capProblem(doc.RatingCap); p != nil {
		return p
	}
	if _, err := s.desk.ApproveID(r.Context(), id, name, ApproveOptions{Scopes: scopes, RatingCap: doc.RatingCap}); err != nil {
		if errors.Is(err, ErrNoPairing) {
			return NotFound("No such pairing waiting: approved, refused or expired.")
		}
		return s.fail(r, err)
	}
	return noContent(w, r)
}

// invitationDoc is an invitation as the API gives it: its link is the approval page's, with the code in its query
// and the server's key (SPEC.md § 5.5, § 5.3).
func (s *Server) invitationDoc(r *http.Request, inv Invitation) (lantern.Invitation, *Problem) {
	verify, p := s.verifyURL(r)
	if p != nil {
		return lantern.Invitation{}, p
	}
	link := verify + map[bool]string{true: "&", false: "?"}[strings.Contains(verify, "?")] + "invitation=" + inv.Code
	if s.spki != "" {
		link += "&spki=" + strings.ToLower(s.spki)
	}
	doc := lantern.Invitation{ID: inv.ID, Code: inv.Code, Link: link, User: inv.User, Scopes: orEmpty(inv.Scopes), Expires: utc(inv.Expires),
		Devices: int64(inv.Devices), Used: int64(inv.Used), RatingCap: inv.RatingCap, Created: timePtr(inv.Created)}
	if inv.Note != "" {
		doc.Note = ptr(inv.Note)
	}
	return doc, nil
}

func (s *Server) handleAdminInvitations(w http.ResponseWriter, r *http.Request) *Problem {
	admin := s.admin()
	if r.Method == http.MethodPost {
		return s.createInvitation(w, r)
	}
	found, err := admin.Invitations(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	docs := make([]lantern.Invitation, 0, len(found))
	for _, inv := range found {
		doc, p := s.invitationDoc(r, inv)
		if p != nil {
			return p
		}
		docs = append(docs, doc)
	}
	pg, p := adminPage(s, r, docs, func(d lantern.Invitation) sortKey { return sortKey{deref(d.Created), d.ID} }, scope("admin-invitations"))
	if p != nil {
		return p
	}
	total := int64(pg.total)
	out := lantern.Invitations{Schema: ptr(int64(lantern.Schema)), Items: orEmpty(pg.items), Total: &total}
	if pg.next != "" {
		out.Next = &pg.next
	}
	s.writeJSON(w, r, http.StatusOK, out)
	return nil
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request) *Problem {
	doc, p := adminDocument[lantern.InvitationCreate](r, "An invitation is {schema, user, scopes, expires, devices, rating_cap?, note?}.")
	if p != nil {
		return p
	}
	user, err := s.accounts.User(r.Context(), doc.User)
	if err != nil {
		return s.fail(r, err)
	}
	if user == nil {
		return badRequest("user is the account the devices join, which exists.")
	}
	scopes, p := scopesOf(doc.Scopes, "scopes")
	if p != nil {
		return p
	}
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(x string) bool { return !slices.Contains(user.Scopes, x) }) {
		return badRequest("scopes are some of the account's own (SPEC.md § 5.5).")
	}
	expires, err := time.Parse(time.RFC3339, doc.Expires)
	now := s.now()
	if err != nil || !expires.After(now) || expires.After(now.AddDate(0, 0, invitationDays)) {
		return badRequest("expires is an RFC 3339 time in the next 30 days (SPEC.md § 5.5).")
	}
	if doc.Devices < 1 || doc.Devices > 100 {
		return badRequest("devices is how many devices may redeem it, 1 to 100.")
	}
	if doc.Note != nil && (lantern.Printable(*doc.Note, lantern.MaxNote) != *doc.Note || strings.Contains(*doc.Note, "\n")) {
		return badRequest("note: 120 bytes at most, without control characters.")
	}
	if p := capProblem(doc.RatingCap); p != nil {
		return p
	}
	admin := s.admin()
	open, err := admin.Invitations(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	if len(open) >= invitationsLimit {
		return slowDown(time.Hour, "At most 1000 invitations at once.")
	}
	inv := Invitation{User: user.Name, Scopes: scopes, Expires: expires.UTC(), Devices: int(doc.Devices), RatingCap: doc.RatingCap}
	if doc.Note != nil {
		inv.Note = *doc.Note
	}
	made, err := admin.CreateInvitation(r.Context(), inv)
	if err != nil {
		return s.fail(r, err)
	}
	out, p := s.invitationDoc(r, made)
	if p != nil {
		return p
	}
	out.Schema = ptr(int64(lantern.Schema))
	s.writeJSON(w, r, http.StatusCreated, out)
	return nil
}

func (s *Server) handleAdminInvitation(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	revoked, err := s.admin().RevokeInvitation(r.Context(), argsOf(r)[0])
	if err != nil {
		return s.fail(r, err)
	}
	if !revoked {
		return NotFound("No such invitation.")
	}
	return noContent(w, r)
}
