// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/rnd"
)

// Pairing (SPEC.md § 5.2), on the server's side: the codes waiting for their user, the poll
// addresses, the approval, and the token given once.

const (
	codeSymbols  = 8 // 40 bits (SPEC.md § 5.2)
	pendingLimit = 1000
)

// ErrNoPairing is what the approval of a code nobody waits with answers: it is unknown, expired,
// refused or decided already.
var ErrNoPairing = errors.New("lantern: no pairing waits with this code")

// limiter allows count events per window per key (an address).
type limiter struct {
	mu     sync.Mutex
	count  int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(count int, window time.Duration) *limiter {
	return &limiter{count: count, window: window, hits: map[string][]time.Time{}}
}

// wait is how long before the next event of key; 0 when it may happen now.
func (l *limiter) wait(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waitLocked(key, now)
}

func (l *limiter) waitLocked(key string, now time.Time) time.Duration {
	hits := l.hits[key][:0:0]
	for _, t := range l.hits[key] {
		if t.After(now.Add(-l.window)) {
			hits = append(hits, t)
		}
	}
	l.hits[key] = hits
	if len(l.hits) > 10000 {
		for k, v := range l.hits {
			if len(v) == 0 || !v[len(v)-1].After(now.Add(-l.window)) {
				delete(l.hits, k)
			}
		}
	}
	if len(hits) < l.count {
		return 0
	}
	return hits[0].Add(l.window).Sub(now)
}

func (l *limiter) record(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits[key] = append(l.hits[key], now)
}

// hit is wait, with the event recorded when it may happen.
func (l *limiter) hit(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.waitLocked(key, now); w > 0 {
		return w
	}
	l.hits[key] = append(l.hits[key], now)
	return 0
}

// slowDown is the 429 `slow_down` with Retry-After (L-5.2-8).
func slowDown(wait time.Duration, detail string) *Problem {
	p := NewProblem(429, "slow_down", detail)
	p.Title = "Slow down"
	p.Header = http.Header{"Retry-After": {strconv.Itoa(max(1, int(math.Ceil(wait.Seconds()))))}}
	return p
}

// Pairing is a pairing that waits for its user: what the server's approval page shows (SPEC.md § 5.2).
type Pairing struct {
	// ID names it in the administration API; it is not a secret.
	ID string
	// Code is the code the device shows and the user types, in groups of 4.
	Code string
	// Device is the device's name, and Scopes what it asks for.
	Device string
	Scopes []string
	// Bound reports whether the device sent a key, and Fingerprint is that key's short fingerprint (SPEC.md § 5.3),
	// empty without one.
	Bound       bool
	Fingerprint string
	Created     time.Time
	Expires     time.Time
}

// ApproveOptions say what a user approved of a pairing.
type ApproveOptions struct {
	// Scopes narrows what the device asked for; nil approves all of it. The token holds those of them
	// that the account holds (L-5.2-4).
	Scopes []string
	// RatingCap is the cap the token carries (SPEC.md § 5.6): the device never sets it.
	RatingCap *lantern.RatingCap
	// Invitation is the id of the invitation that approved it (SPEC.md § 5.5).
	Invitation string
}

type entry struct {
	Pairing
	poll     string
	key      []byte
	until    time.Time
	interval int
	state    string // pending, approved, refused
	polled   time.Time
	user     string
	granted  []string
	cap      *lantern.RatingCap
	invited  string // the invitation's id
}

// PairingDesk holds the pairings that wait, and gives the tokens of those approved. The server makes
// one over its Accounts; the application's approval page or its administration drives it
// (Server.Pairing). A code lives 10 minutes at most.
type PairingDesk struct {
	accounts Accounts
	interval int
	expires  int
	lifetime time.Duration
	now      func() time.Time
	mu       sync.Mutex
	pending  map[string]*entry // by poll address
}

func newPairingDesk(accounts Accounts, interval, expires int, lifetime time.Duration, now func() time.Time) *PairingDesk {
	return &PairingDesk{accounts: accounts, interval: interval, expires: expires, lifetime: lifetime, now: now,
		pending: map[string]*entry{}}
}

func (d *PairingDesk) purge(now time.Time) {
	for poll, e := range d.pending {
		if !e.until.After(now) {
			delete(d.pending, poll)
		}
	}
}

func randomText(prefix string, n int) string {
	raw := rnd.Bytes(n)
	return prefix + base64.RawURLEncoding.EncodeToString(raw)
}

// start is a pairing waiting for its user.
func (d *PairingDesk) start(device string, scopes []string, key []byte) (*entry, *Problem) {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(now)
	if len(d.pending) >= pendingLimit {
		return nil, slowDown(time.Duration(d.interval)*time.Second, "Too many pairings are waiting; try again later.")
	}
	var code string
	for {
		code = NewCode(codeSymbols)
		taken := false
		for _, e := range d.pending {
			if TypedCode(e.Code) == TypedCode(code) {
				taken = true
				break
			}
		}
		if !taken {
			break
		}
	}
	e := &entry{
		Pairing: Pairing{ID: randomText("pr_", 9), Code: code, Device: device, Scopes: scopes, Bound: key != nil,
			Fingerprint: keyFingerprint(key), Created: now.UTC(), Expires: now.Add(time.Duration(d.expires) * time.Second).UTC()},
		poll: randomText("p_", 24), // 192 bits: whoever has it collects the token
		key:  key, until: now.Add(time.Duration(d.expires) * time.Second), interval: d.interval, state: "pending",
	}
	d.pending[e.poll] = e
	return e, nil
}

func (d *PairingDesk) byCode(typed string) *entry {
	code := TypedCode(typed)
	for _, e := range d.pending {
		if e.state == "pending" && subtle.ConstantTimeCompare([]byte(TypedCode(e.Code)), []byte(code)) == 1 {
			return e
		}
	}
	return nil
}

// ByCode is the pairing that waits with this code, as the user typed it (L-5.2-14); nil when none.
func (d *PairingDesk) ByCode(typed string) *Pairing {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(d.now())
	if e := d.byCode(typed); e != nil {
		p := e.Pairing
		p.Scopes = slices.Clone(p.Scopes)
		return &p
	}
	return nil
}

// Waiting are the pairings that wait, the oldest first.
func (d *PairingDesk) Waiting() []Pairing {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(d.now())
	var out []Pairing
	for _, e := range d.pending {
		if e.state == "pending" {
			p := e.Pairing
			p.Scopes = slices.Clone(p.Scopes)
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Pairing) int { return a.Created.Compare(b.Created) })
	return out
}

// Approve approves the pairing with this code for the account user, with the scopes it asked for (or
// those of opts among them) that the account holds (SPEC.md § 5.2). It returns the scopes granted.
// The token is made when the device polls, and given once: the desk never holds one. Approval is the
// server's alone, through its own page or its administration (L-5.2-2): never through the device.
func (d *PairingDesk) Approve(ctx context.Context, typed, user string, opts ApproveOptions) ([]string, error) {
	return d.approve(ctx, func() *entry { return d.byCode(typed) }, user, opts)
}

// ApproveID is Approve for the pairing of this id, as the administration API names it (SPEC.md § 5.7).
func (d *PairingDesk) ApproveID(ctx context.Context, id, user string, opts ApproveOptions) ([]string, error) {
	return d.approve(ctx, func() *entry { return d.byID(id) }, user, opts)
}

func (d *PairingDesk) approve(ctx context.Context, find func() *entry, user string, opts ApproveOptions) ([]string, error) {
	account, err := d.accounts.User(ctx, user)
	if err != nil {
		return nil, err
	}
	if account == nil {
		return nil, errors.New("lantern: no such account")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(d.now())
	e := find()
	if e == nil {
		return nil, ErrNoPairing
	}
	return d.approveEntry(e, account, opts), nil
}

// approveEntry approves e for account, with the scopes it asked for (or those of opts among them) that the
// account holds. Called under the desk's lock.
func (d *PairingDesk) approveEntry(e *entry, account *User, opts ApproveOptions) []string {
	wanted := e.Scopes
	if opts.Scopes != nil {
		wanted = slices.DeleteFunc(slices.Clone(wanted), func(s string) bool { return !slices.Contains(opts.Scopes, s) })
	}
	granted := slices.DeleteFunc(slices.Clone(wanted), func(s string) bool { return !slices.Contains(account.Scopes, s) })
	e.state, e.user, e.granted, e.cap, e.invited = "approved", account.Name, granted, opts.RatingCap, opts.Invitation
	return slices.Clone(granted)
}

// startInvited is a pairing approved at once by an invitation (SPEC.md § 5.5): its device collects its token at
// its first poll.
func (d *PairingDesk) startInvited(device string, scopes []string, key []byte, account *User, inv *Invitation) (*entry, *Problem) {
	e, p := d.start(device, scopes, key)
	if p != nil {
		return nil, p
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.approveEntry(e, account, ApproveOptions{Scopes: inv.Scopes, RatingCap: inv.RatingCap, Invitation: inv.ID})
	return e, nil
}

func (d *PairingDesk) byID(id string) *entry {
	for _, e := range d.pending {
		if e.state == "pending" && e.ID == id {
			return e
		}
	}
	return nil
}

// Refuse refuses the pairing with this code: its device is told 410 at its next poll.
func (d *PairingDesk) Refuse(typed string) error {
	return d.refuse(func() *entry { return d.byCode(typed) })
}

// RefuseID is Refuse for the pairing of this id (SPEC.md § 5.7).
func (d *PairingDesk) RefuseID(id string) error {
	return d.refuse(func() *entry { return d.byID(id) })
}

func (d *PairingDesk) refuse(find func() *entry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(d.now())
	e := find()
	if e == nil {
		return ErrNoPairing
	}
	e.state = "refused"
	return nil
}

// ForgetUser drops the pairings approved for an account that is deleted and not yet collected: their devices
// are told 410 at their next poll (SPEC.md § 5.7, L-5.7-7).
func (d *PairingDesk) ForgetUser(user string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for poll, e := range d.pending {
		if e.user == user {
			delete(d.pending, poll)
		}
	}
}

// peek is the key of the pairing at a poll address, when it has one.
func (d *PairingDesk) peek(poll string) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(d.now())
	if e := d.pending[poll]; e != nil {
		return e.key
	}
	return nil
}

// poll answers a poll: the token's document once approved (given once), nil while waiting; a *Problem
// 410 when refused, expired, collected or unknown, 429 when polled too fast. The interval is counted
// from the last poll answered, never from one refused (L-5.2-15).
func (d *PairingDesk) poll(ctx context.Context, poll string) (*lantern.PairingToken, *Problem, error) {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.purge(now)
	e := d.pending[poll]
	if e == nil {
		return nil, NewProblem(410, "gone", "Refused, expired, already collected or unknown."), nil
	}
	gap := time.Duration(float64(e.interval) * 0.8 * float64(time.Second))
	if !e.polled.IsZero() && now.Sub(e.polled) < gap {
		return nil, slowDown(gap-now.Sub(e.polled), "Poll every "+strconv.Itoa(e.interval)+" seconds."), nil
	}
	e.polled = now
	switch e.state {
	case "refused":
		delete(d.pending, poll)
		return nil, NewProblem(410, "gone", "The user refused this device."), nil
	case "approved":
	default:
		return nil, nil, nil
	}
	token, device, err := d.accounts.Issue(ctx, e.user, e.Device, e.granted,
		IssueOptions{Key: e.key, RatingCap: e.cap, Lifetime: d.lifetime, Invitation: e.invited})
	if err != nil {
		return nil, nil, err
	}
	delete(d.pending, poll)
	doc := &lantern.PairingToken{Schema: lantern.Schema, Token: token, Scopes: device.Scopes}
	if doc.Scopes == nil {
		doc.Scopes = []string{}
	}
	bound := device.Bound()
	doc.Bound = &bound
	if d.lifetime > 0 {
		seconds := int64(d.lifetime / time.Second)
		doc.Expires = &seconds
	}
	doc.RatingCap = e.cap
	return doc, nil, nil
}

// deviceKey reads a device's public key of a pairing request (SPEC.md § 5.4): 400 unless it is an
// Ed25519 key that decodes canonically and is not of small order (L-5.4-12).
func deviceKey(key *lantern.DeviceKey) ([]byte, *Problem) {
	raw, err := base64.StdEncoding.Strict().DecodeString(key.PublicKey)
	if err != nil || key.Alg != lantern.SignatureAlg || !lantern.IsPublicKey(raw) {
		return nil, badRequest("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.")
	}
	return raw, nil
}

// verifyURL is the address of the approval page, absolute.
func (s *Server) verifyURL(r *http.Request) (string, *Problem) {
	if strings.Contains(s.verify, "://") {
		return s.verify, nil
	}
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, "/?#@ \t") {
		return "", badRequest("No Host this server can read.")
	}
	return s.scheme(r) + "://" + strings.ToLower(host) + s.verify, nil
}

// clientAddr is the address a request counts against: its peer, or what the application names. An IPv4-mapped IPv6
// address counts as its IPv4 one and any other IPv6 address as its /64, since a network hands a host a whole /64 and
// a limit per full address is one a client walks around.
func (s *Server) clientAddr(r *http.Request) string {
	var host string
	if s.addrOf != nil {
		host = s.addrOf(r)
	} else {
		host = r.RemoteAddr
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
		host = strings.Trim(host, "[]")
	}
	return limiterKey(host)
}

// limiterKey is host as a limit counts it; what is no IP address is kept as it is.
func limiterKey(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr().String()
	}
	return ip.String()
}

// checkInvitedScopes is a 400 when the invitation of code is redeemable and holds none of the scopes asked, for the
// account's too; it spends nothing. An invitation that is unknown is left to Redeem, which answers 410.
func (s *Server) checkInvitedScopes(r *http.Request, admin AccountAdmin, code string, asked []string) *Problem {
	list, err := admin.Invitations(r.Context())
	if err != nil {
		return s.fail(r, err)
	}
	typed := []byte(TypedCode(code))
	var found *Invitation
	for i := range list { // every code is compared, in time that tells nothing of which matched
		if subtle.ConstantTimeCompare([]byte(TypedCode(list[i].Code)), typed) == 1 {
			found = &list[i]
		}
	}
	if found == nil {
		return nil
	}
	account, err := s.accounts.User(r.Context(), found.User)
	if err != nil {
		return s.fail(r, err)
	}
	if account == nil {
		return nil
	}
	for _, scope := range asked {
		if slices.Contains(found.Scopes, scope) && slices.Contains(account.Scopes, scope) {
			return nil
		}
	}
	return badRequest("The invitation holds none of the scopes this device asks for.")
}

// handlePairStart is POST <base>/v1/pairing (SPEC.md § 5.2), without a token.
func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	raw, p := document(r)
	if p != nil {
		return p
	}
	canonical, err := lantern.Canonical(raw)
	var req lantern.PairingRequest
	if err != nil || req.UnmarshalJSON(canonical) != nil {
		return badRequest("A pairing request is {schema, device, scopes, key?, invitation?}.")
	}
	device := strings.TrimSpace(req.Device)
	if device == "" || lantern.Printable(device, lantern.MaxName) != device {
		return badRequest("device is the device's name, 512 bytes at most, without control characters.")
	}
	scopes := OrderedScopes(req.Scopes)
	if len(scopes) == 0 {
		return badRequest("scopes names none of " + strings.Join(Scopes, ", ") + ".")
	}
	var key []byte
	switch {
	case req.Key != nil:
		if key, p = deviceKey(req.Key); p != nil {
			return p
		}
	case s.boundOnly:
		p := NewProblem(400, "key_required", "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}).")
		p.Title = "Device key required"
		return p
	}
	addr, now := s.clientAddr(r), s.now()
	if wait := s.pairLimit.hit(addr, now); wait > 0 {
		return slowDown(wait, "Too many pairing requests from this address.")
	}
	var inv *Invitation
	if req.Invitation != nil { // a device with an invitation is approved at once (SPEC.md § 5.5)
		if wait := s.attempts.wait(addr, now); wait > 0 {
			return slowDown(wait, "Too many attempts at invitations from this address.")
		}
		admin, _ := s.accounts.(AccountAdmin)
		if admin != nil {
			// A device that asks for nothing the invitation can give is refused before the invitation is spent.
			if p := s.checkInvitedScopes(r, admin, *req.Invitation, scopes); p != nil {
				return p
			}
			found, err := admin.Redeem(r.Context(), *req.Invitation)
			if err != nil {
				return s.fail(r, err)
			}
			inv = found
		}
		if inv == nil {
			s.attempts.record(addr, now)
			p := Gone("This invitation is unknown, expired, revoked or used up.")
			p.Title = "Invitation gone"
			return p
		}
	}
	verify, p := s.verifyURL(r)
	if p != nil {
		return p
	}
	var e *entry
	if inv != nil {
		account, err := s.accounts.User(r.Context(), inv.User)
		if err != nil {
			return s.fail(r, err)
		}
		if account == nil {
			return Gone("This invitation is unknown, expired, revoked or used up.")
		}
		e, p = s.desk.startInvited(device, scopes, key, account, inv)
	} else {
		e, p = s.desk.start(device, scopes, key)
	}
	if p != nil {
		return p
	}
	s.announcePairing(e.Pairing)
	complete := verify + map[bool]string{true: "&", false: "?"}[strings.Contains(verify, "?")] + "code=" + url.QueryEscape(e.Code)
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, lantern.PairingCode{
		Schema: lantern.Schema, Code: e.Code, Verify: verify, VerifyComplete: complete,
		Poll: s.base + "/v1/pairing/" + e.poll, Interval: int64(e.interval), Expires: int64(s.desk.expires),
	})
	return nil
}

// handlePairPoll is GET <base>/v1/pairing/{poll}: 202 while the user has not decided, the token once
// approved, 410 otherwise. A pairing with a key polls with requests signed by it, and the token is
// given to no other (L-5.4-11).
func (s *Server) handlePairPoll(w http.ResponseWriter, r *http.Request) *Problem {
	if _, p := query(r); p != nil {
		return p
	}
	poll := argsOf(r)[0]
	if key := s.desk.peek(poll); key != nil {
		if p := s.verifySignature(r, key, false); p != nil {
			return p
		}
	}
	doc, p, err := s.desk.poll(r.Context(), poll)
	if err != nil {
		return s.fail(r, err)
	}
	if p != nil {
		return p
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if doc == nil {
		setVary(h)
		h.Set("Content-Length", "0")
		w.WriteHeader(http.StatusAccepted)
		return nil
	}
	s.writeJSON(w, r, http.StatusOK, doc)
	return nil
}

func setVary(h http.Header) { h.Set("Vary", "Authorization, Lantern-Platform, Accept-Language") }

// approvalPage is the server's own approval step, minimal (SPEC.md § 5.2, § 5.3): it shows the short
// fingerprint of the server's key next to the code asked, and approves nothing by itself (L-5.2-11).
// Signing the user in, and approving, are the application's: it serves its own page through
// Options.Approval, or approves from an admin app.
func (s *Server) approvalPage(w http.ResponseWriter, r *http.Request) *Problem {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return methodNotAllowed([]string{"GET", "HEAD"})
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		code = r.URL.Query().Get("invitation")
	}
	if len(code) > 64 {
		code = code[:64]
	}
	shown := "(no TLS key: plain HTTP on loopback)"
	if s.fingerprint != "" {
		shown = s.fingerprint
	}
	page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1"><title>Pair a device</title></head><body>` +
		`<h1>Pair a device</h1><p>This server's key: <code>` + html.EscapeString(shown) + `</code>. Compare it with the one the device shows.</p>` +
		`<p>Sign in on this server to approve a device: an administrator approves it from an admin app.</p>` +
		`<form method="get" action="` + html.EscapeString(s.verify) + `"><label>Code <input name="code" value="` + html.EscapeString(code) +
		`" autocomplete="off"></label> <button>Continue</button></form></body></html>`
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(page))
	}
	return nil
}

// announcePairing tells the streams of an administrator that a pairing waits for approval (SPEC.md § 18.2), as the list of
// § 5.7 gives it.
func (s *Server) announcePairing(p Pairing) {
	data := map[string]any{"schema": lantern.Schema, "id": p.ID, "code": p.Code, "device": p.Device, "expires": utc(p.Expires)}
	if p.Fingerprint != "" {
		data["key"] = p.Fingerprint
	}
	s.emit("pairing", data, "", "", "")
}
