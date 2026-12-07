// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

// caller is who a request comes from: anonymous (no token), or the account of a token.
type caller struct {
	state    string // anonymous, active, frozen
	name     string
	device   string // the name of the paired device
	deviceID string // its id (d_…)
	scopes   []string
	key      []byte
	cap      *lantern.RatingCap
}

// setupAccounts reads the options of tokens, pairing and signatures.
func (s *Server) setupAccounts(opts Options) error {
	s.accounts, s.public = opts.Accounts, opts.Public || opts.Accounts == nil
	s.schemeName, s.addrOf, s.approval = opts.Scheme, opts.ClientAddr, opts.Approval
	if opts.Scheme != "" && opts.Scheme != "http" && opts.Scheme != "https" {
		return errors.New(`lantern: Scheme is "http" or "https"`)
	}
	if opts.Accounts == nil {
		if opts.BoundOnly || opts.Skew != 0 || opts.Verify != "" || opts.Approval != nil || opts.SPKI != "" ||
			opts.PairInterval != 0 || opts.PairExpires != 0 || opts.TokenLifetime != 0 {
			return errors.New("lantern: tokens, pairing and signatures need Options.Accounts")
		}
		return nil
	}
	s.boundOnly = opts.BoundOnly
	skew := opts.Skew
	if skew == 0 {
		skew = 300
	}
	if skew < 60 || skew > 900 {
		return errors.New("lantern: Skew is 60 to 900 seconds (SPEC.md § 5.4)")
	}
	s.skew = time.Duration(skew) * time.Second
	s.nonces = newNonces(s.skew)
	s.verify = opts.Verify
	if s.verify == "" {
		s.verify = "/pair"
	}
	if strings.Contains(s.verify, "://") {
		if !strings.HasPrefix(s.verify, "https://") && !strings.HasPrefix(s.verify, "http://") {
			return errors.New("lantern: Verify is a path on the origin or an absolute http(s) URL")
		}
	} else if !strings.HasPrefix(s.verify, "/") || strings.ContainsAny(s.verify, "?#") {
		return errors.New("lantern: Verify is a path on the origin (/pair) or an absolute URL")
	} else {
		if s.verify == "/.well-known/lantern" || s.verify == s.base || strings.HasPrefix(s.verify, s.base+"/") {
			return errors.New("lantern: Verify is not one of the server's own routes")
		}
		s.approvalPath = s.verify
	}
	if opts.Approval != nil && s.approvalPath == "" {
		return errors.New("lantern: Approval is served at Verify, which must be a path")
	}
	if opts.SPKI != "" {
		short, err := lantern.ShortFingerprint(opts.SPKI)
		if err != nil {
			return fmt.Errorf("lantern: SPKI is the SHA-256 of the server's key, 64 hex digits: %w", err)
		}
		s.fingerprint, s.spki = short, strings.ToLower(opts.SPKI)
	}
	interval, expires := opts.PairInterval, opts.PairExpires
	if interval == 0 {
		interval = 5
	}
	if expires == 0 {
		expires = 600
	}
	if interval < 1 || interval > 60 {
		return errors.New("lantern: PairInterval is 1 to 60 seconds (SPEC.md § 5.2)")
	}
	if expires < 1 || expires > 600 {
		return errors.New("lantern: PairExpires is 1 to 600 seconds: a code lives 10 minutes at most (L-5.2-6)")
	}
	if opts.TokenLifetime < 0 {
		return errors.New("lantern: TokenLifetime is not negative")
	}
	s.desk = newPairingDesk(opts.Accounts, interval, expires, opts.TokenLifetime, s.now)
	s.pairLimit, s.attempts = newLimiter(30, time.Minute), newLimiter(10, 10*time.Minute)
	return nil
}

// Pairing is the desk of the pairings that wait: the application's approval page or its
// administration approves or refuses through it (SPEC.md § 5.2). It is nil without Options.Accounts.
func (s *Server) Pairing() *PairingDesk { return s.desk }

// offered reports whether the server has the family at all.
func (s *Server) offered(family string) bool {
	switch family {
	case "library":
		return true
	case "pairing", "signatures":
		return s.accounts != nil
	case "titles":
		return s.titleSource() != nil
	case "changes":
		return s.journal() != nil
	case "sections":
		return s.sectionSource() != nil
	case "homebrew":
		return s.homebrewSource() != nil
	case "cheats":
		return s.cheatSource() != nil
	case "cheats.write":
		return s.cheatWriter() != nil
	case "saves":
		return s.saves != nil
	case "encrypted_saves":
		return s.saves != nil && s.encrypted
	case "requests":
		return s.requests != nil
	case "admin":
		return s.admin() != nil
	case "admin.requests":
		return s.admin() != nil && s.requests != nil
	case "events":
		return s.events != nil
	case "peers":
		return s.grantKey != nil
	case "sync", "sync.write":
		return s.sync != nil
	case "deltas":
		return s.chunkSource() != nil
	}
	return false
}

// account is who calls: no token is the anonymous caller, a token the account of its device. A
// malformed Authorization, or a token this server does not know, is 401 (SPEC.md § 5.1).
func (s *Server) account(r *http.Request) (*caller, *Problem) {
	header := r.Header.Get("Authorization")
	if header == "" {
		anonymous := &caller{state: "anonymous"}
		if s.public {
			anonymous.scopes = []string{"library"}
		}
		return anonymous, nil
	}
	scheme, value, _ := strings.Cut(strings.TrimSpace(header), " ")
	value = strings.TrimSpace(value)
	if !strings.EqualFold(scheme, "bearer") || value == "" {
		if s.accounts == nil {
			return nil, unauthorized("This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.", false)
		}
		return nil, unauthorized("Send a token: Authorization: Bearer <token>.", false)
	}
	if s.accounts == nil {
		return nil, unauthorized("Unknown, revoked or expired token.", true)
	}
	device, err := s.accounts.DeviceOf(r.Context(), value)
	if err != nil {
		return nil, s.fail(r, err)
	}
	var user *User
	if device != nil {
		if user, err = s.accounts.User(r.Context(), device.User); err != nil {
			return nil, s.fail(r, err)
		}
	}
	if device == nil || user == nil {
		return nil, unauthorized("Unknown, revoked or expired token.", true)
	}
	c := &caller{state: "active", name: user.Name, device: device.Name, deviceID: device.ID, key: device.Key, cap: lantern.StricterCap(device.RatingCap, user.RatingCap)}
	if user.State == "frozen" || device.Suspended {
		c.state = "frozen"
	}
	for _, scope := range device.Scopes { // a token never holds a scope its account does not
		if slices.Contains(user.Scopes, scope) {
			c.scopes = append(c.scopes, scope)
		}
	}
	c.scopes = OrderedScopes(c.scopes)
	return c, nil
}

// checkSignature checks the signature of a request whose token is bound to a key (L-5.4-3), or
// refuses a token no key binds when the server takes only bound ones (`bearer_only` false).
func (s *Server) checkSignature(r *http.Request, c *caller) *Problem {
	switch {
	case c.key != nil:
		return s.verifySignature(r, c.key, true)
	case s.boundOnly && c.state != "anonymous":
		return signatureProblem("signature_required",
			"This server takes only tokens bound to a device key: pair this device again, with a key.", true, false, "")
	}
	return nil
}

// allow is whether the caller may use the family (SPEC.md § 4.2, § 5.1): 401 for an anonymous caller
// where a token is needed, 403 `account_frozen`, 403 `forbidden` without the scope.
func (s *Server) allow(c *caller, family string) *Problem {
	if !s.offered(family) {
		return NotFound("This server does not offer it.")
	}
	if family == "pairing" { // whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
		return nil
	}
	if c.state == "anonymous" && !s.mayUse(c, family) {
		return unauthorized("This server asks for a token.", false)
	}
	if c.state == "frozen" {
		p := NewProblem(403, "account_frozen", "This account may do nothing for now.")
		p.Title = "Account frozen"
		return p
	}
	if !s.mayUse(c, family) {
		if family == "events" {
			return NewProblem(403, "forbidden", "This account may read no event.")
		}
		return NewProblem(403, "forbidden", "This account lacks the scope "+scopeOf[family]+".")
	}
	return nil
}

// mayUse is whether the caller's scopes open the family: the scope it asks for, and for `events` the scope of any kind of
// event (SPEC.md § 18.2: it is offered to whoever may read one).
func (s *Server) mayUse(c *caller, family string) bool {
	if family == "events" {
		for _, scope := range eventScopes {
			if slices.Contains(c.scopes, scope) {
				return true
			}
		}
		return false
	}
	return slices.Contains(c.scopes, scopeOf[family])
}

// scopeOf is the scope each family of routes asks for.
var scopeOf = map[string]string{
	"library": "library", "titles": "library", "changes": "library", "sections": "library", "homebrew": "library",
	"cheats": "cheats", "cheats.write": "cheats.write", "saves": "saves", "encrypted_saves": "saves", "requests": "requests",
	"admin": "admin", "admin.requests": "admin", "peers": "library", "deltas": "library", "sync": "sync.read",
	"sync.write": "sync.write", "events": "",
}

// features are the handshake's, for this caller: a family is offered to it, or 0 (SPEC.md § 4.2).
// `pairing` and `signatures` are the same for every caller (L-4.2-5).
func (s *Server) features(c *caller) map[string]int64 {
	features := map[string]int64{}
	for _, f := range lantern.Families {
		features[f] = 0
	}
	for _, f := range lantern.Families {
		if _, served := scopeOf[f]; served && s.allow(c, f) == nil {
			features[f] = lantern.Schema
		}
	}
	if s.accounts != nil {
		features["pairing"], features["signatures"] = lantern.Schema, lantern.Schema
	}
	return features
}

// accountDoc is the handshake's `account` (SPEC.md § 4.2).
func (s *Server) accountDoc(c *caller) lantern.Account {
	doc := lantern.Account{State: c.state, Scopes: c.scopes, RatingCap: c.cap}
	if doc.Scopes == nil {
		doc.Scopes = []string{}
	}
	if c.name != "" {
		name := c.name
		doc.Name = &name
	}
	if c.state != "anonymous" {
		bound := c.key != nil
		doc.Bound = &bound
	}
	return doc
}
