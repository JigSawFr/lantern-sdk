// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// B16: the limits count an IPv6 host as its /64, an invitation is spent only by a pairing that can use it, and a
// deleted account's leftovers go on the retry of a delete that failed half way.

func TestPairingLimitCountsAnIPv6HostAsItsSlash64(t *testing.T) {
	var n atomic.Int64
	f := newFixture(t, server.Options{Accounts: server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library", "admin"}}),
		ClientAddr: func(*http.Request) string { return fmt.Sprintf("2001:db8:0:1::%x", n.Add(1)) }})
	limited := false
	for range 40 { // 30 a minute: a host walking the low 64 bits is still one host
		body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Switch", "scopes": []string{"library"}})
		if f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").StatusCode == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("a client walks around the limit by changing the low 64 bits of its address")
	}
}

func TestInvitationIsNotSpentByARequestItsScopesCannotUse(t *testing.T) {
	k := newKeep(t, server.Options{})
	expires := k.clk.now().Add(3600e9).Format("2006-01-02T15:04:05Z")
	var inv lantern.Invitation
	k.json("et_lea", "POST", "/admin/invitations", map[string]any{"schema": 1, "user": "sam", "scopes": []string{"library"}, "expires": expires, "devices": 1}).json(t, &inv)
	pair := func(scopes ...string) response {
		key, _ := lantern.GenerateSigningKey()
		body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Switch", "scopes": scopes, "invitation": inv.Code, "key": key.Document()})
		return k.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	}
	pair("saves").problem(t, 400, "bad_request") // none of what it asks is in the invitation
	if r := pair("library"); r.StatusCode != 200 {
		t.Fatalf("the invitation was spent by a refused request: %d %s", r.StatusCode, r.body)
	}
}

// flakySaves fails the first Forget.
type flakySaves struct {
	*server.MemorySaves
	failed bool
	forgot []string
}

func (f *flakySaves) Forget(ctx context.Context, user string) error {
	if !f.failed {
		f.failed = true
		return errors.New("disk full")
	}
	f.forgot = append(f.forgot, user)
	return f.MemorySaves.Forget(ctx, user)
}

func TestDeleteAccountRetryFinishesWhatFailed(t *testing.T) {
	saves := &flakySaves{MemorySaves: server.NewMemorySaves()}
	k2 := newKeep(t, server.Options{Saves: saves})
	if r := k2.as("et_lea", "DELETE", "/admin/users/sam?confirm=sam", nil); r.StatusCode < 500 {
		t.Fatalf("the failure is told: %d", r.StatusCode)
	}
	k2.as("et_lea", "DELETE", "/admin/users/sam?confirm=sam", nil) // the retry
	if len(saves.forgot) != 1 || saves.forgot[0] != "sam" {
		t.Fatalf("the retry leaves the saves of the account kept: %v", saves.forgot)
	}
}
