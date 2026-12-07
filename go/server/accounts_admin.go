// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Accounts' administration and invitations (SPEC.md § 5.5, § 5.7): the family `admin`.

// invitationSymbols is the length of an invitation's code: 80 bits at least (SPEC.md § 5.5).
const invitationSymbols = 16

// ErrAccountExists is what AccountAdmin.CreateUser answers for a name that is taken: the API says 409.
var ErrAccountExists = errors.New("lantern: this account exists")

// ErrAccountKept is what AccountAdmin.DeleteUser answers for an account the store will not delete (one its own
// configuration defines, a file it only reads): the API says 409, with this text as the detail.
var ErrAccountKept = errors.New("lantern: this account is defined by the server's configuration")

// Invitation lets a device pair without anyone signing in (SPEC.md § 5.5).
type Invitation struct {
	ID string
	// Code is the secret that redeems it: 16 symbols of the pairing alphabet, in groups of 4.
	Code string
	// User is the account the devices join, Scopes what they may do (some of the account's).
	User   string
	Scopes []string
	// Expires is when it stops, 30 days ahead at most; Devices how many may redeem it (1 to 100), Used how many did.
	Expires time.Time
	Devices int
	Used    int
	// RatingCap is the cap its devices carry (SPEC.md § 5.6).
	RatingCap *lantern.RatingCap
	Note      string
	Created   time.Time
}

// Redeemable reports whether the invitation can still pair a device at now.
func (i Invitation) Redeemable(now time.Time) bool { return i.Used < i.Devices && i.Expires.After(now) }

// AccountAdmin is what an Accounts also implements to offer the family `admin` (SPEC.md § 5.7) and
// invitations (§ 5.5): the accounts to list, make, change and delete, and the invitations. MemoryAccounts
// implements it. Every method is called per request, from several goroutines.
type AccountAdmin interface {
	// Users are the accounts, by name.
	Users(ctx context.Context) ([]User, error)
	// CreateUser makes an account; ErrAccountExists for a name that is taken.
	CreateUser(ctx context.Context, u User) error
	// UpdateUser changes an account's state (when not empty) and scopes (when not nil); a nil account for an
	// unknown name.
	UpdateUser(ctx context.Context, name, state string, scopes []string) (*User, error)
	// DeleteUser deletes an account, its devices and its invitations at once (SPEC.md § 5.7, L-5.7-7); false
	// for an unknown name, ErrAccountKept for one the store will not delete.
	DeleteUser(ctx context.Context, name string) (bool, error)
	// CreateInvitation keeps an invitation, giving it its id, code and creation time.
	CreateInvitation(ctx context.Context, inv Invitation) (Invitation, error)
	// Invitations are those that can still be redeemed, the oldest first.
	Invitations(ctx context.Context) ([]Invitation, error)
	// RevokeInvitation revokes an invitation: its code gives 410; false for an unknown id.
	RevokeInvitation(ctx context.Context, id string) (bool, error)
	// Redeem counts a device against the invitation of code (as typed, L-5.5-4) at once, even when devices redeem
	// it together (L-5.5-2), and returns it; nil when it is unknown, expired, revoked or used up.
	Redeem(ctx context.Context, code string) (*Invitation, error)
}

// CreateUser implements AccountAdmin.
func (m *MemoryAccounts) CreateUser(_ context.Context, u User) error {
	if !AccountName.MatchString(u.Name) {
		return errors.New("lantern: an account's name is 1 to 64 letters, digits, '.', '_' and '-'")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[u.Name]; ok {
		return ErrAccountExists
	}
	switch u.State {
	case "":
		u.State = "active"
	case "active", "frozen":
	default:
		return errors.New("lantern: an account is active or frozen")
	}
	u.Scopes = OrderedScopes(u.Scopes)
	if u.Created.IsZero() {
		u.Created = m.now().UTC()
	}
	m.users[u.Name] = u
	return nil
}

// Users implements AccountAdmin.
func (m *MemoryAccounts) Users(context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		u.Scopes = slices.Clone(u.Scopes)
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b User) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// UpdateUser implements AccountAdmin.
func (m *MemoryAccounts) UpdateUser(_ context.Context, name, state string, scopes []string) (*User, error) {
	if state != "" && state != "active" && state != "frozen" {
		return nil, errors.New("lantern: an account is active or frozen")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[name]
	if !ok {
		return nil, nil
	}
	if state != "" {
		u.State = state
	}
	if scopes != nil {
		u.Scopes = OrderedScopes(scopes)
	}
	m.users[name] = u
	u.Scopes = slices.Clone(u.Scopes)
	return &u, nil
}

// DeleteUser implements AccountAdmin.
func (m *MemoryAccounts) DeleteUser(_ context.Context, name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[name]; !ok {
		return false, nil
	}
	delete(m.users, name)
	for h, d := range m.devices {
		if d.User == name {
			delete(m.devices, h)
		}
	}
	for id, inv := range m.invitations {
		if inv.User == name {
			delete(m.invitations, id)
		}
	}
	return true, nil
}

// CreateInvitation implements AccountAdmin.
func (m *MemoryAccounts) CreateInvitation(_ context.Context, inv Invitation) (Invitation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[inv.User]; !ok {
		return Invitation{}, errors.New("lantern: no such account")
	}
	for {
		inv.Code = NewCode(invitationSymbols)
		taken := false
		for _, other := range m.invitations {
			if TypedCode(other.Code) == TypedCode(inv.Code) {
				taken = true
				break
			}
		}
		if !taken {
			break
		}
	}
	inv.ID = randomID("i_", 9)
	inv.Used = 0
	inv.Scopes = OrderedScopes(inv.Scopes)
	inv.Created = m.now().UTC()
	m.invitations[inv.ID] = inv
	return inv, nil
}

// Invitations implements AccountAdmin.
func (m *MemoryAccounts) Invitations(context.Context) ([]Invitation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Invitation
	for _, inv := range m.invitations {
		if inv.Redeemable(m.now()) {
			inv.Scopes = slices.Clone(inv.Scopes)
			out = append(out, inv)
		}
	}
	slices.SortFunc(out, func(a, b Invitation) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// RevokeInvitation implements AccountAdmin.
func (m *MemoryAccounts) RevokeInvitation(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.invitations[id]
	delete(m.invitations, id)
	return ok, nil
}

// Redeem implements AccountAdmin.
func (m *MemoryAccounts) Redeem(_ context.Context, code string) (*Invitation, error) {
	typed := []byte(TypedCode(code))
	m.mu.Lock()
	defer m.mu.Unlock()
	var found *Invitation
	for id, inv := range m.invitations { // every code is compared, in time that tells nothing of which matched
		if subtle.ConstantTimeCompare([]byte(TypedCode(inv.Code)), typed) == 1 {
			c := m.invitations[id]
			found = &c
		}
	}
	if found == nil || !found.Redeemable(m.now()) {
		return nil, nil
	}
	if _, ok := m.users[found.User]; !ok {
		return nil, nil
	}
	found.Used++
	m.invitations[found.ID] = *found
	out := *found
	out.Scopes = slices.Clone(found.Scopes)
	return &out, nil
}
