// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	lantern "github.com/JigSawFr/lantern-sdk/go"
)

// CodeAlphabet is the pairing alphabet (SPEC.md § 5.2): no 0, O, 1 or I.
const CodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// Scopes are the scopes a token holds, in the order the handshake lists them (SPEC.md § 4.2).
var Scopes = []string{"library", "saves", "cheats", "cheats.write", "requests", "admin", "sync.read", "sync.write"}

// AccountName is the form of an account's name (SPEC.md § 5.7).
var AccountName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// OrderedScopes are the scopes this package knows among scopes, in their order, each once.
func OrderedScopes(scopes []string) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range Scopes {
		if slices.Contains(scopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// NewToken is a new token: `et_` and 256 random bits (SPEC.md § 5.1 asks for 128 at least).
func NewToken() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("lantern: no randomness: " + err.Error())
	}
	return "et_" + base64.RawURLEncoding.EncodeToString(raw)
}

// TokenHash is what a server keeps of a token (SPEC.md § 5.1): its SHA-256, in hex.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewDeviceID is a device's id (SPEC.md § 5.7): `d_` and 16 hex digits.
func NewDeviceID() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		panic("lantern: no randomness: " + err.Error())
	}
	return "d_" + hex.EncodeToString(raw)
}

// NewCode is a code of the pairing alphabet, symbols long, in groups of 4 joined by `-` (SPEC.md § 5.2).
func NewCode(symbols int) string {
	raw := make([]byte, symbols)
	if _, err := rand.Read(raw); err != nil {
		panic("lantern: no randomness: " + err.Error())
	}
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(CodeAlphabet[c&31]) // 256 is a multiple of the alphabet's 32 symbols: no bias
	}
	return b.String()
}

// TypedCode is a code as a user typed it, compared without case, spaces or dashes (L-5.2-14).
func TypedCode(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// User is an account (SPEC.md § 5.7): its name, state and scopes. It holds no password: the server's
// own means sign its user in. Its RatingCap holds for every device of the account, whatever the cap
// a device carries.
type User struct {
	Name string
	// Scopes are what the account may be given; a device's are cut back to them.
	Scopes []string
	// State is `active` (the default) or `frozen`.
	State     string
	Created   time.Time
	RatingCap *lantern.RatingCap
}

// Device is a paired device and its token (SPEC.md § 5.1), as kept: the token's hash, never the token.
type Device struct {
	ID        string
	TokenHash string
	User      string
	Name      string
	Scopes    []string
	Created   time.Time
	// Key is the device's public key (32 bytes) when it paired with one: the token is then bound to it
	// (SPEC.md § 5.4).
	Key       []byte
	RatingCap *lantern.RatingCap
	// Expires is when the token stops working; the zero time is never.
	Expires time.Time
	// Suspended holds the device back: it stays paired and is answered as a frozen account.
	Suspended bool
	// Invitation is the id of the invitation the device paired with (SPEC.md § 5.5); empty when it did not.
	Invitation string
}

// Bound reports whether the token is bound to a device key.
func (d Device) Bound() bool { return len(d.Key) > 0 }

// Live reports whether the token has not expired at now.
func (d Device) Live(now time.Time) bool { return d.Expires.IsZero() || d.Expires.After(now) }

// IssueOptions are what a token is issued with.
type IssueOptions struct {
	// Key binds the token to a device's public key (SPEC.md § 5.4).
	Key []byte
	// RatingCap is the cap the token carries (SPEC.md § 5.6), set by whoever approved it.
	RatingCap *lantern.RatingCap
	// Lifetime is how long the token lives; zero is for ever.
	Lifetime time.Duration
	// Invitation is the id of the invitation the device came by (SPEC.md § 5.5).
	Invitation string
}

// Accounts is where a server keeps its accounts and devices, so that it can issue tokens by pairing
// and check them (SPEC.md § 5.1). An application implements it over its own store; MemoryAccounts is
// a complete one held in memory. Every method is called per request, from several goroutines.
//
// A method that finds nothing returns a nil pointer and a nil error. Invitations and the
// administration of accounts (SPEC.md § 5.5, § 5.7) are the family `admin`'s: a store that also implements
// AccountAdmin offers it.
type Accounts interface {
	// User is the account named name; nil when there is none.
	User(ctx context.Context, name string) (*User, error)
	// DeviceOf is the live device whose token is token (by its hash); nil when the token is unknown,
	// revoked or expired.
	DeviceOf(ctx context.Context, token string) (*Device, error)
	// Issue makes a token for a device of user with scopes, and returns it with the device as kept.
	Issue(ctx context.Context, user, device string, scopes []string, opts IssueOptions) (string, *Device, error)
	// Devices are the live devices, of user when it is not empty.
	Devices(ctx context.Context, user string) ([]Device, error)
	// Revoke revokes a device's token at once; false when there is none.
	Revoke(ctx context.Context, deviceID string) (bool, error)
}

// MemoryAccounts is an Accounts held in memory: for tests, demos, and as a reference to read.
type MemoryAccounts struct {
	mu          sync.RWMutex
	users       map[string]User
	devices     map[string]Device // by token hash
	invitations map[string]Invitation
	now         func() time.Time
}

// NewMemoryAccounts is a store holding users.
func NewMemoryAccounts(users ...User) *MemoryAccounts {
	m := &MemoryAccounts{users: map[string]User{}, devices: map[string]Device{}, invitations: map[string]Invitation{}, now: time.Now}
	for _, u := range users {
		_ = m.AddUser(u)
	}
	return m
}

// SetClock sets the clock tokens expire by (default time.Now).
func (m *MemoryAccounts) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

// AddUser adds an account, or replaces the one of that name. Its scopes are ordered, its state
// `active` when empty.
func (m *MemoryAccounts) AddUser(u User) error {
	if !AccountName.MatchString(u.Name) {
		return errors.New("lantern: an account's name is 1 to 64 letters, digits, '.', '_' and '-'")
	}
	switch u.State {
	case "":
		u.State = "active"
	case "active", "frozen":
	default:
		return errors.New("lantern: an account is active or frozen")
	}
	u.Scopes = OrderedScopes(u.Scopes)
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.Created.IsZero() {
		u.Created = m.now().UTC()
	}
	m.users[u.Name] = u
	return nil
}

// SetState freezes or thaws an account: its devices answer 403 `account_frozen` while it is frozen.
func (m *MemoryAccounts) SetState(name, state string) error {
	if state != "active" && state != "frozen" {
		return errors.New("lantern: an account is active or frozen")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[name]
	if !ok {
		return errors.New("lantern: no such account")
	}
	u.State = state
	m.users[name] = u
	return nil
}

// User implements Accounts.
func (m *MemoryAccounts) User(_ context.Context, name string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[name]
	if !ok {
		return nil, nil
	}
	u.Scopes = slices.Clone(u.Scopes)
	return &u, nil
}

// DeviceOf implements Accounts.
func (m *MemoryAccounts) DeviceOf(_ context.Context, token string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// The map is keyed by the token's SHA-256: a lookup tells nothing of a token that its hash does not.
	d, ok := m.devices[TokenHash(token)]
	if !ok || !d.Live(m.now()) {
		return nil, nil
	}
	d.Scopes = slices.Clone(d.Scopes)
	return &d, nil
}

// Issue implements Accounts.
func (m *MemoryAccounts) Issue(_ context.Context, user, device string, scopes []string, opts IssueOptions) (string, *Device, error) {
	token := NewToken()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[user]; !ok {
		return "", nil, errors.New("lantern: no such account")
	}
	d := Device{ID: NewDeviceID(), TokenHash: TokenHash(token), User: user, Name: device, Scopes: OrderedScopes(scopes),
		Created: m.now().UTC(), Key: slices.Clone(opts.Key), RatingCap: opts.RatingCap, Invitation: opts.Invitation}
	if opts.Lifetime > 0 {
		d.Expires = m.now().Add(opts.Lifetime).UTC()
	}
	m.devices[d.TokenHash] = d
	return token, &d, nil
}

// AddToken keeps a token the server did not issue here (a demo's, or one moved from another store).
func (m *MemoryAccounts) AddToken(token, user, device string, scopes []string, opts IssueOptions) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[user]; !ok {
		return nil, errors.New("lantern: no such account")
	}
	d := Device{ID: NewDeviceID(), TokenHash: TokenHash(token), User: user, Name: device, Scopes: OrderedScopes(scopes),
		Created: m.now().UTC(), Key: slices.Clone(opts.Key), RatingCap: opts.RatingCap}
	if opts.Lifetime > 0 {
		d.Expires = m.now().Add(opts.Lifetime).UTC()
	}
	m.devices[d.TokenHash] = d
	return &d, nil
}

// Devices implements Accounts.
func (m *MemoryAccounts) Devices(_ context.Context, user string) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Device
	for _, d := range m.devices {
		if d.Live(m.now()) && (user == "" || d.User == user) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Device) int {
		if c := strings.Compare(a.User, b.User); c != 0 {
			return c
		}
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// Revoke implements Accounts.
func (m *MemoryAccounts) Revoke(_ context.Context, deviceID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, d := range m.devices {
		if d.ID == deviceID {
			delete(m.devices, h)
			return true, nil
		}
	}
	return false, nil
}
