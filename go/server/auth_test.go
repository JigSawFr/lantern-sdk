// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// clock is a clock the tests move.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// private is a fixture whose library is for devices that paired: an account `lea` that may hold `library`
// and `saves`, a clock the test moves, and the options it adds to.
func private(t *testing.T, opts server.Options) (*fixture, *server.MemoryAccounts, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library", "saves"}})
	accounts.SetClock(clk.now)
	opts.Accounts, opts.Now = accounts, clk.now
	f := newFixture(t, opts)
	f.clk = clk
	return f, accounts, clk
}

// signed does the request as a device of key and token does: its Authorization, its Content-Digest and its
// signature (SPEC.md § 5.4), at the time created gives (the clock's when 0).
func (f *fixture) signed(key *lantern.SigningKey, token, method, path string, body []byte, created int64, nonce string) response {
	f.t.Helper()
	if created == 0 && f.clk != nil {
		created = f.clk.now().Unix()
	}
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		h.Set("Content-Type", "application/json")
	}
	if err := lantern.SignRequest(key, method, f.ts.URL+path, h, body, lantern.SignOptions{Created: created, Nonce: nonce}); err != nil {
		f.t.Fatal(err)
	}
	var headers []string
	for k, v := range h {
		headers = append(headers, k, v[0])
	}
	return f.do(method, path, body, headers...)
}

func problemCode(t *testing.T, r response) string {
	t.Helper()
	var p lantern.Problem
	r.json(t, &p)
	return p.Code
}

// paired makes a device of lea's that paired with a key, through the whole flow, and returns its token.
func paired(t *testing.T, f *fixture, clk *clock, scopes ...string) (string, *lantern.SigningKey) {
	t.Helper()
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": scopes,
		"key": map[string]string{"alg": "ed25519", "public_key": key.PublicBase64()}})
	res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	if res.StatusCode != 200 {
		t.Fatalf("pairing: %d %s", res.StatusCode, res.body)
	}
	var code lantern.PairingCode
	res.json(t, &code)
	if _, err := f.s.Pairing().Approve(context.Background(), strings.ToLower(strings.ReplaceAll(code.Code, "-", " ")), "lea", server.ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	clk.advance(10 * time.Second)
	poll := f.signed(key, "", "GET", strings.TrimPrefix(code.Poll, ""), nil, 0, "")
	if poll.StatusCode != 200 {
		t.Fatalf("poll: %d %s", poll.StatusCode, poll.body)
	}
	var token lantern.PairingToken
	poll.json(t, &token)
	return token.Token, key
}

func TestPairingFlow(t *testing.T) {
	f, accounts, clk := private(t, server.Options{CORSOrigins: []string{demo.Origin}})
	ctx := context.Background()
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	// Anonymously: the handshake names the server, offers pairing and signatures, and nothing else.
	var hello lantern.Handshake
	res := f.get("/")
	res.json(t, &hello)
	if res.StatusCode != 200 || hello.Account.State != "anonymous" || hello.Features["pairing"] != 1 || hello.Features["signatures"] != 1 ||
		hello.Features["library"] != 0 || hello.Auth == nil || !hello.Auth.BearerOnly || hello.Auth.Skew != 300 || len(hello.Account.Scopes) != 0 {
		t.Fatalf("handshake %d %+v %+v", res.StatusCode, hello.Account, hello.Features)
	}
	res = f.get("/apps")
	res.problem(t, 401, "unauthorized")
	if c := res.Header.Get("WWW-Authenticate"); c != `Bearer realm="lantern"` {
		t.Fatalf("challenge %q", c)
	}

	// A device asks for a code, with its key.
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"saves", "library", "admin"},
		"key": map[string]string{"alg": "ed25519", "public_key": key.PublicBase64()}})
	res = f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("ETag") != "" {
		t.Fatalf("pairing: %d %v %s", res.StatusCode, res.Header, res.body)
	}
	var code lantern.PairingCode
	res.json(t, &code)
	if len(strings.ReplaceAll(code.Code, "-", "")) != 8 || code.Interval != 5 || code.Expires != 600 ||
		code.Verify != f.ts.URL+"/pair" || code.VerifyComplete != f.ts.URL+"/pair?code="+code.Code || !strings.HasPrefix(code.Poll, "/api/lantern/v1/pairing/p_") {
		t.Fatalf("code %+v", code)
	}
	for _, r := range strings.ReplaceAll(code.Code, "-", "") {
		if !strings.ContainsRune(server.CodeAlphabet, r) {
			t.Fatalf("%q is not of the alphabet", code.Code)
		}
	}
	waiting := f.s.Pairing().Waiting()
	if len(waiting) != 1 || waiting[0].Device != "Lea's Switch" || !waiting[0].Bound || strings.Join(waiting[0].Scopes, ",") != "library,saves,admin" {
		t.Fatalf("waiting %+v", waiting)
	}

	// Its poll: unsigned or signed by another key, 401; signed by its own, 202 (L-5.4-11).
	f.do("GET", code.Poll, nil).problem(t, 401, "signature_required")
	other, _ := lantern.GenerateSigningKey()
	f.signed(other, "", "GET", code.Poll, nil, 0, "").problem(t, 401, "signature_invalid")
	clk.advance(10 * time.Second)
	res = f.signed(key, "", "GET", code.Poll, nil, 0, "")
	if res.StatusCode != 202 || len(res.body) != 0 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("poll while waiting: %d %q %v", res.StatusCode, res.body, res.Header)
	}

	// Approved: for lea, with what she holds of what was asked for, a code typed with its dashes and case lost.
	granted, err := f.s.Pairing().Approve(ctx, strings.ToLower(strings.ReplaceAll(code.Code, "-", " ")), "lea", server.ApproveOptions{
		RatingCap: &lantern.RatingCap{Age: ptr(int64(12))}})
	if err != nil || strings.Join(granted, ",") != "library,saves" {
		t.Fatalf("approve: %v %v", granted, err)
	}
	if _, err := f.s.Pairing().Approve(ctx, code.Code, "lea", server.ApproveOptions{}); err == nil {
		t.Fatal("a pairing is approved once")
	}
	clk.advance(10 * time.Second)
	res = f.signed(key, "", "GET", code.Poll, nil, 0, "")
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("ETag") != "" {
		t.Fatalf("poll: %d %s", res.StatusCode, res.body)
	}
	var token lantern.PairingToken
	res.json(t, &token)
	if !strings.HasPrefix(token.Token, "et_") || len(token.Token) < 40 || strings.Join(token.Scopes, ",") != "library,saves" || token.Bound == nil || !*token.Bound ||
		token.Expires != nil || token.RatingCap == nil || *token.RatingCap.Age != 12 {
		t.Fatalf("token %+v", token)
	}
	clk.advance(10 * time.Second)
	f.signed(key, "", "GET", code.Poll, nil, 0, "").problem(t, 410, "gone") // given once

	// Only a hash of the token is kept.
	devices, _ := accounts.Devices(ctx, "lea")
	if len(devices) != 1 || devices[0].TokenHash != server.TokenHash(token.Token) || strings.Contains(devices[0].TokenHash, token.Token) || !devices[0].Bound() {
		t.Fatalf("devices %+v", devices)
	}

	// Calls: signed they are taken; unsigned, wrongly signed, or replayed, they are not.
	res = f.signed(key, token.Token, "GET", "/api/lantern/v1/apps?page_size=2", nil, 0, "")
	if res.StatusCode != 200 {
		t.Fatalf("signed call: %d %s", res.StatusCode, res.body)
	}
	if c := res.Header.Get("Cache-Control"); c != "private" {
		t.Fatalf("an authenticated answer is %q", c)
	}
	f.get("/apps?page_size=2", "Authorization", "Bearer "+token.Token).problem(t, 401, "signature_required")
	r := f.get("/apps?page_size=2", "Authorization", "Bearer "+token.Token)
	if c := r.Header.Get("WWW-Authenticate"); c != `Bearer realm="lantern", error="invalid_token"` ||
		r.Header.Get("Accept-Signature") != `lantern=("@method" "@target-uri" "authorization");keyid="`+key.KeyID()+`";alg="ed25519"` {
		t.Fatalf("challenge %q, accept %q", c, r.Header.Get("Accept-Signature"))
	}
	f.signed(other, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, "").problem(t, 401, "signature_invalid")
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, clk.now().Unix()-301, "").problem(t, 401, "signature_expired")
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, clk.now().Unix()+301, "").problem(t, 401, "signature_expired")
	nonce := lantern.NewNonce()
	if res := f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, nonce); res.StatusCode != 200 {
		t.Fatalf("a new nonce: %d", res.StatusCode)
	}
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, nonce).problem(t, 401, "signature_replayed")
	// A body with its digest; one that does not match it; one without it.
	req, _ := json.Marshal(map[string]any{"schema": 1, "installed": []any{}, "want": []string{"base"}})
	if res := f.signed(key, token.Token, "POST", "/api/lantern/v1/apps/missing?platform=switch", req, 0, ""); res.StatusCode != 200 {
		t.Fatalf("signed POST: %d %s", res.StatusCode, res.body)
	}
	h := http.Header{"Authorization": {"Bearer " + token.Token}, "Content-Type": {"application/json"}}
	if err := lantern.SignRequest(key, "POST", f.ts.URL+"/api/lantern/v1/apps/missing?platform=switch", h, req, lantern.SignOptions{Created: f.clk.now().Unix()}); err != nil {
		t.Fatal(err)
	}
	f.do("POST", "/api/lantern/v1/apps/missing?platform=switch", append([]byte(nil), req[:len(req)-1]...), "Authorization", h.Get("Authorization"),
		"Content-Type", "application/json", "Content-Digest", h.Get("Content-Digest"), "Signature-Input", h.Get("Signature-Input"),
		"Signature", h.Get("Signature")).problem(t, 422, "digest_mismatch")
	h = http.Header{"Authorization": {"Bearer " + token.Token}}
	if err := lantern.SignRequest(key, "POST", f.ts.URL+"/api/lantern/v1/apps/missing?platform=switch", h, nil, lantern.SignOptions{Created: f.clk.now().Unix()}); err != nil {
		t.Fatal(err)
	}
	f.do("POST", "/api/lantern/v1/apps/missing?platform=switch", req, "Authorization", h.Get("Authorization"), "Content-Type", "application/json",
		"Signature-Input", h.Get("Signature-Input"), "Signature", h.Get("Signature")).problem(t, 401, "signature_invalid")

	// The handshake of the device: its account, its scopes, its cap, bound.
	res = f.signed(key, token.Token, "GET", "/api/lantern/v1/", nil, 0, "")
	res.json(t, &hello)
	if res.StatusCode != 200 || hello.Account.State != "active" || *hello.Account.Name != "lea" || !*hello.Account.Bound ||
		strings.Join(hello.Account.Scopes, ",") != "library,saves" || *hello.Account.RatingCap.Age != 12 || hello.Features["library"] != 1 ||
		hello.Features["saves"] != 0 || hello.Features["pairing"] != 1 {
		t.Fatalf("handshake %d %+v %+v", res.StatusCode, hello.Account, hello.Features)
	}
	// A token never holds a scope its account does not: the account's are cut back, the token's are too.
	accounts.AddUser(server.User{Name: "lea", Scopes: []string{"saves"}})
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, "").problem(t, 403, "forbidden")
	accounts.AddUser(server.User{Name: "lea", Scopes: []string{"library", "saves"}})
	// Frozen: every feature at 0 but the two, and 403.
	accounts.SetState("lea", "frozen")
	res = f.signed(key, token.Token, "GET", "/api/lantern/v1/", nil, 0, "")
	res.json(t, &hello)
	if res.StatusCode != 200 || hello.Account.State != "frozen" || hello.Features["library"] != 0 || hello.Features["pairing"] != 1 {
		t.Fatalf("frozen handshake %d %+v", res.StatusCode, hello.Features)
	}
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, "").problem(t, 403, "account_frozen")
	accounts.SetState("lea", "active")
	// Revoked: 401 from the next request on.
	if ok, _ := accounts.Revoke(ctx, devices[0].ID); !ok {
		t.Fatal("revoke")
	}
	f.signed(key, token.Token, "GET", "/api/lantern/v1/apps", nil, 0, "").problem(t, 401, "unauthorized")
	f.signed(key, token.Token, "GET", "/api/lantern/v1/", nil, 0, "").problem(t, 401, "unauthorized")
}

func TestPublicServerThatPairs(t *testing.T) {
	f, _, clk := private(t, server.Options{Public: true})
	var hello lantern.Handshake
	res := f.get("/")
	res.json(t, &hello)
	if hello.Account.State != "anonymous" || strings.Join(hello.Account.Scopes, ",") != "library" || hello.Features["library"] != 1 || hello.Features["pairing"] != 1 {
		t.Fatalf("handshake %+v %+v", hello.Account, hello.Features)
	}
	if res := f.get("/apps?page_size=1"); res.StatusCode != 200 {
		t.Fatalf("a public library: %d", res.StatusCode)
	}
	token, key := paired(t, f, clk, "library")
	if res := f.signed(key, token, "GET", "/api/lantern/v1/apps?page_size=1", nil, 0, ""); res.StatusCode != 200 {
		t.Fatalf("a paired device: %d", res.StatusCode)
	}
	f.get("/apps", "Authorization", "Bearer et_nope").problem(t, 401, "unauthorized")
	f.get("/apps", "Authorization", "Basic bGVhOnB3").problem(t, 401, "unauthorized")
	if c := f.get("/apps", "Authorization", "Basic bGVhOnB3").Header.Get("WWW-Authenticate"); strings.Contains(strings.ToLower(c), "basic") {
		t.Fatalf("a Basic challenge: %q", c)
	}
}

func TestBearerOnlyTokens(t *testing.T) {
	// A token no key binds is taken as a bearer token, unsigned, where the server allows it.
	f, accounts, _ := private(t, server.Options{})
	accounts.AddToken("et_unbound-token-of-the-test-0123456789", "lea", "Old console", []string{"library"}, server.IssueOptions{})
	if res := f.get("/apps?page_size=1", "Authorization", "Bearer et_unbound-token-of-the-test-0123456789"); res.StatusCode != 200 {
		t.Fatalf("bearer only: %d %s", res.StatusCode, res.body)
	}
	// And not where it does not: `auth.bearer_only` false, `key_required`, `signature_required`.
	f, accounts, _ = private(t, server.Options{BoundOnly: true})
	accounts.AddToken("et_unbound-token-of-the-test-0123456789", "lea", "Old console", []string{"library"}, server.IssueOptions{})
	var hello lantern.Handshake
	f.get("/").json(t, &hello)
	if hello.Auth == nil || hello.Auth.BearerOnly {
		t.Fatalf("auth %+v", hello.Auth)
	}
	f.get("/apps?page_size=1", "Authorization", "Bearer et_unbound-token-of-the-test-0123456789").problem(t, 401, "signature_required")
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"library"}})
	res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	res.problem(t, 400, "key_required")
}

func TestPairingRequests(t *testing.T) {
	f, _, _ := private(t, server.Options{})
	key, _ := lantern.GenerateSigningKey()
	good := map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"library"}}
	with := func(k string, v any) map[string]any {
		out := map[string]any{}
		for a, b := range good {
			out[a] = b
		}
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
		return out
	}
	identity := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	order8, _ := hex.DecodeString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	cases := map[string]map[string]any{
		"no device":       with("device", nil),
		"an empty device": with("device", "  "),
		"a control":       with("device", "Lea\x00"),
		"no scopes":       with("scopes", nil),
		"unknown scopes":  with("scopes", []string{"everything"}),
		"a number":        with("scopes", 3),
		"not a key":       with("key", map[string]string{"alg": "ed25519", "public_key": "AAAA"}),
		"identity":        with("key", map[string]string{"alg": "ed25519", "public_key": identity}),
		"small order":     with("key", map[string]string{"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(order8)}),
		"another alg":     with("key", map[string]string{"alg": "rsa", "public_key": key.PublicBase64()}),
		"unpadded":        with("key", map[string]string{"alg": "ed25519", "public_key": strings.TrimRight(key.PublicBase64(), "=")}),
		"too new":         with("schema", 2),
	}
	for name, doc := range cases {
		body, _ := json.Marshal(doc)
		res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
		if res.StatusCode != 400 && !(name == "too new" && res.StatusCode == 422) {
			t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
		}
	}
	if f.s.Pairing() == nil || len(f.s.Pairing().Waiting()) != 0 {
		t.Fatal("a refused request leaves a pairing waiting")
	}
	// Methods and the query.
	f.get("/pairing").problem(t, 405, "bad_request")
	f.do("POST", "/api/lantern/v1/pairing?x=1&x=2", nil, "Content-Type", "application/json").problem(t, 400, "bad_request")
	f.do("POST", "/api/lantern/v1/pairing/p_nothing", nil).problem(t, 405, "bad_request")
	f.get("/pairing/p_unknown").problem(t, 410, "gone")
	// An invitation this server does not hold.
	body, _ := json.Marshal(with("invitation", "ABCD-EFGH-JKLM-NPQR"))
	f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").problem(t, 410, "gone")
	// An unsigned body and a keyless one are taken where bearer tokens are.
	body, _ = json.Marshal(good)
	if res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json"); res.StatusCode != 200 {
		t.Fatalf("a pairing without a key: %d %s", res.StatusCode, res.body)
	}
}

func TestPairingLimits(t *testing.T) {
	f, _, clk := private(t, server.Options{PairInterval: 10, PairExpires: 60})
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"library"}})
	var code lantern.PairingCode
	res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	res.json(t, &code)
	if code.Interval != 10 || code.Expires != 60 {
		t.Fatalf("code %+v", code)
	}
	// Polls: the first is answered, one too soon is 429 with the seconds left, counted from the last one answered.
	if res := f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")); res.StatusCode != 202 {
		t.Fatalf("first poll %d", res.StatusCode)
	}
	clk.advance(3 * time.Second)
	res = f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1"))
	res.problem(t, 429, "slow_down")
	if res.Header.Get("Retry-After") != "5" {
		t.Fatalf("Retry-After %q", res.Header.Get("Retry-After"))
	}
	clk.advance(1 * time.Second) // a refused poll does not push the next one back (L-5.2-15)
	if r := f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")); r.StatusCode != 429 || r.Header.Get("Retry-After") != "4" {
		t.Fatalf("second refusal %d %q", r.StatusCode, r.Header.Get("Retry-After"))
	}
	clk.advance(4 * time.Second)
	if res := f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")); res.StatusCode != 202 {
		t.Fatalf("poll after the wait: %d", res.StatusCode)
	}
	// A code expires.
	clk.advance(61 * time.Second)
	f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")).problem(t, 410, "gone")
	if f.s.Pairing().ByCode(code.Code) != nil {
		t.Fatal("a code lives 10 minutes at most")
	}
	// Refused: 410.
	res = f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
	res.json(t, &code)
	if err := f.s.Pairing().Refuse(code.Code); err != nil {
		t.Fatal(err)
	}
	f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")).problem(t, 410, "gone")
	// Pairing requests per address: beyond the limit, 429 with Retry-After; a minute later, again.
	var last response
	for i := 0; i < 40; i++ {
		last = f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json")
		if last.StatusCode == 429 {
			break
		}
	}
	last.problem(t, 429, "slow_down")
	if n, err := strconv.Atoi(last.Header.Get("Retry-After")); err != nil || n < 1 || n > 60 {
		t.Fatalf("Retry-After %q", last.Header.Get("Retry-After"))
	}
	clk.advance(61 * time.Second)
	if res := f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json"); res.StatusCode != 200 {
		t.Fatalf("after a minute: %d", res.StatusCode)
	}
}

func TestTokenLifetime(t *testing.T) {
	f, _, clk := private(t, server.Options{TokenLifetime: time.Hour})
	token, key := paired(t, f, clk, "library")
	if res := f.signed(key, token, "GET", "/api/lantern/v1/apps?page_size=1", nil, 0, ""); res.StatusCode != 200 {
		t.Fatalf("a young token: %d", res.StatusCode)
	}
	clk.advance(61 * time.Minute)
	f.signed(key, token, "GET", "/api/lantern/v1/apps?page_size=1", nil, 0, "").problem(t, 401, "unauthorized")
}

func TestApprovalPage(t *testing.T) {
	spki := strings.Repeat("3f9a1c07b2e455d0", 4)
	f, _, _ := private(t, server.Options{SPKI: spki})
	res := f.do("GET", "/pair?code=KQ4M-7TXD", nil)
	page := string(res.body)
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || !strings.Contains(page, "3F9A 1C07 B2E4 55D0") ||
		!strings.Contains(page, "KQ4M-7TXD") || !strings.Contains(page, `name="referrer" content="no-referrer"`) || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("approval page: %d %v\n%s", res.StatusCode, res.Header, page)
	}
	// The code is text on the page, never markup.
	if page := string(f.do("GET", `/pair?code="><script>x</script>`, nil).body); strings.Contains(page, "<script>") {
		t.Fatalf("a code written as markup:\n%s", page)
	}
	f.do("POST", "/pair", nil).problem(t, 405, "bad_request")
	// Opening it approves nothing: the pairing still waits.
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"library"}})
	var code lantern.PairingCode
	f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").json(t, &code)
	f.do("GET", strings.TrimPrefix(code.VerifyComplete, f.ts.URL), nil)
	if res := f.get(strings.TrimPrefix(code.Poll, "/api/lantern/v1")); res.StatusCode != 202 {
		t.Fatalf("poll after the page: %d", res.StatusCode)
	}
	// The application's own page takes its place.
	own := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("own page")) })
	f, _, _ = private(t, server.Options{Approval: own, Verify: "/devices/pair"})
	if res := f.do("GET", "/devices/pair", nil); string(res.body) != "own page" {
		t.Fatalf("own page: %s", res.body)
	}
	if !f.s.Owns("/devices/pair") || f.s.Patterns()[len(f.s.Patterns())-1] != "/devices/pair" {
		t.Fatalf("patterns %v", f.s.Patterns())
	}
}

func TestAccountOptions(t *testing.T) {
	lib, _ := demo.Library()
	accounts := server.NewMemoryAccounts()
	for name, opts := range map[string]server.Options{
		"bound only without accounts": {BoundOnly: true},
		"pairing without accounts":    {PairInterval: 5},
		"skew too short":              {Accounts: accounts, Skew: 59},
		"skew too long":               {Accounts: accounts, Skew: 901},
		"interval":                    {Accounts: accounts, PairInterval: 61},
		"expires":                     {Accounts: accounts, PairExpires: 601},
		"verify a query":              {Accounts: accounts, Verify: "/pair?x"},
		"verify a route":              {Accounts: accounts, Verify: "/api/lantern/v1/apps"},
		"verify not a path":           {Accounts: accounts, Verify: "pair"},
		"approval at a url":           {Accounts: accounts, Verify: "https://shelf.example.org/pair", Approval: http.NotFoundHandler()},
		"spki":                        {Accounts: accounts, SPKI: "abc"},
		"scheme":                      {Accounts: accounts, Scheme: "ftp"},
		"negative lifetime":           {Accounts: accounts, TokenLifetime: -time.Second},
	} {
		opts.UID, opts.Name = uid, "Test shelf"
		if _, err := server.New(lib, opts); err == nil {
			t.Errorf("%s: the options were taken", name)
		}
	}
	s, err := server.New(lib, server.Options{UID: uid, Name: "Test shelf", Accounts: accounts, Verify: "https://shelf.example.org/pair", Skew: 60})
	if err != nil || len(s.Patterns()) != 2 {
		t.Fatalf("an absolute verify: %v %v", err, s.Patterns())
	}
	if s, _ := server.New(lib, server.Options{UID: uid, Name: "Test shelf"}); s.Pairing() != nil {
		t.Fatal("a server without accounts pairs")
	}
}

func TestAnonymousServerRefusesWhatItDoesNotKnow(t *testing.T) {
	// Without accounts, no route of pairing: not offered.
	f := newFixture(t, server.Options{})
	body, _ := json.Marshal(map[string]any{"schema": 1, "device": "Lea's Switch", "scopes": []string{"library"}})
	f.do("POST", "/api/lantern/v1/pairing", body, "Content-Type", "application/json").problem(t, 404, "not_found")
	f.get("/pairing/p_x").problem(t, 404, "not_found")
}

func TestRobustHeaders(t *testing.T) {
	f, _, clk := private(t, server.Options{})
	token, _ := paired(t, f, clk, "library")
	for name, headers := range map[string][]string{
		"empty input":   {"Signature-Input", "", "Signature", "lantern=:AA==:"},
		"junk":          {"Signature-Input", "junk", "Signature", "junk"},
		"too long":      {"Signature-Input", "lantern=" + strings.Repeat("a", 2000), "Signature", "lantern=:" + strings.Repeat("A", 86) + "==:"},
		"another label": {"Signature-Input", `sig1=("@method");created=1;nonce="tQ0Vb3Yt7sXx2c1mZ8kq4A";keyid="x";alg="ed25519"`, "Signature", "sig1=:AA==:"},
		"a second alg":  {"Signature-Input", `lantern=("@method" "@target-uri" "authorization");created=1;nonce="tQ0Vb3Yt7sXx2c1mZ8kq4A";keyid="If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";alg="rsa"`, "Signature", "lantern=:" + strings.Repeat("A", 86) + "==:"},
		"short nonce":   {"Signature-Input", `lantern=("@method" "@target-uri" "authorization");created=1;nonce="abc";keyid="If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";alg="ed25519"`, "Signature", "lantern=:" + strings.Repeat("A", 86) + "==:"},
		"not a number":  {"Signature-Input", `lantern=("@method" "@target-uri" "authorization");created=x;nonce="tQ0Vb3Yt7sXx2c1mZ8kq4A";keyid="If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";alg="ed25519"`, "Signature", "lantern=:" + strings.Repeat("A", 86) + "==:"},
		"a bad base64":  {"Signature-Input", `lantern=("@method" "@target-uri" "authorization");created=1;nonce="tQ0Vb3Yt7sXx2c1mZ8kq4A";keyid="If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk";alg="ed25519"`, "Signature", "lantern=:" + strings.Repeat("A", 85) + "!==:"},
	} {
		res := f.get("/apps", append([]string{"Authorization", "Bearer " + token}, headers...)...)
		if res.StatusCode != 401 {
			t.Errorf("%s: %d %s", name, res.StatusCode, res.body)
			continue
		}
		if code := problemCode(t, res); code != "signature_required" && code != "signature_invalid" {
			t.Errorf("%s: %s", name, code)
		}
	}
}

// The specification's vectors of signed requests (vectors/signatures.json): each request it accepts is
// taken, and each it refuses gives the code it names, in order.
func TestSignatureVectors(t *testing.T) {
	type request struct {
		Name    string            `json:"name"`
		Method  string            `json:"method"`
		URI     string            `json:"uri"`
		Body    string            `json:"body"`
		Headers map[string]string `json:"headers"`
	}
	var v struct {
		Key struct {
			Public string `json:"public_key"`
		} `json:"key"`
		Token      string `json:"token"`
		ServerTime int64  `json:"server_time"`
		Skew       int    `json:"skew"`
		Accepted   []request
		Refused    []struct {
			Name    string
			Request request
			Code    string
			After   []string
		}
	}
	testutil.Vectors(t, "signatures", &v)
	public, err := base64.StdEncoding.DecodeString(v.Key.Public)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Unix(v.ServerTime, 0)}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}})
	if _, err := accounts.AddToken(v.Token, "lea", "Vector device", []string{"library"}, server.IssueOptions{Key: public}); err != nil {
		t.Fatal(err)
	}
	lib, _ := demo.Library()
	s, err := server.New(lib, server.Options{UID: uid, Name: "Vectors", Accounts: accounts, Now: clk.now, Scheme: "https", Skew: v.Skew})
	if err != nil {
		t.Fatal(err)
	}
	send := func(r request) (int, string) {
		u := strings.TrimPrefix(r.URI, "https://")
		host, target, _ := strings.Cut(u, "/")
		req := httptest.NewRequest(r.Method, "/"+target, strings.NewReader(r.Body))
		req.Host = host
		for k, val := range r.Headers {
			req.Header.Set(k, val)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		var p lantern.Problem
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		return rec.Code, p.Code
	}
	for _, r := range v.Accepted {
		if status, code := send(r); status == 401 || status == 422 {
			t.Errorf("accepted %q: %d %s", r.Name, status, code)
		}
	}
	for _, r := range v.Refused {
		status, code := send(r.Request)
		if status != 401 && status != 422 || code != r.Code {
			t.Errorf("refused %q: %d %s, expected %s", r.Name, status, code, r.Code)
		}
	}
}

// FuzzSignedRequest: whatever Signature-Input, Signature, Authorization and Content-Digest say, a request to a server
// with a bound token is answered 401, 403, 404, 413 or 422 or served, never with a 500 and never by a panic.
func FuzzSignedRequest(f *testing.F) {
	key, _ := lantern.GenerateSigningKey()
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}})
	accounts.AddToken("et_fuzz-token-0123456789-0123456789", "lea", "Fuzz", []string{"library"}, server.IssueOptions{Key: key.Public()})
	lib, _ := demo.Library()
	s, err := server.New(lib, server.Options{UID: uid, Name: "Fuzz", Accounts: accounts})
	if err != nil {
		f.Fatal(err)
	}
	h := http.Header{"Authorization": {"Bearer et_fuzz-token-0123456789-0123456789"}}
	_ = lantern.SignRequest(key, "GET", "http://example.com/api/lantern/v1/apps", h, nil, lantern.SignOptions{})
	f.Add(h.Get("Signature-Input"), h.Get("Signature"), "sha-256=:AAAA:", "Bearer et_fuzz-token-0123456789-0123456789")
	f.Add("lantern=(", "lantern=::", "", "Bearer")
	f.Fuzz(func(t *testing.T, input, signature, digest, authorization string) {
		req := httptest.NewRequest("POST", "/api/lantern/v1/apps/missing?platform=switch", strings.NewReader(`{"schema":1,"installed":[],"want":["base"]}`))
		for k, v := range map[string]string{"Signature-Input": input, "Signature": signature, "Content-Digest": digest, "Authorization": authorization, "Content-Type": "application/json"} {
			if strings.ContainsAny(v, "\r\n\x00") {
				return
			}
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("%d for %q %q %q %q", rec.Code, input, signature, digest, authorization)
		}
	})
}

// The SDK's own client pairs with its own server, with a key, and reads the library with a signed token.
func TestClientPairsWithServer(t *testing.T) {
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}})
	f := newFixture(t, server.Options{Accounts: accounts})
	ctx := context.Background()
	c, err := client.New(f.ts.URL+"/", client.Options{Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	for _, err := range c.Apps(ctx, client.ListOptions{}) {
		if err == nil {
			t.Fatal("a private library read without a token")
		}
		break
	}
	p, err := c.Pair(ctx, "Lea's Switch", []string{"library"}, client.PairOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := c.PollPairing(ctx, p); err != nil || token != nil {
		t.Fatalf("poll before approval: %v %v", token, err)
	}
	if _, err := f.s.Pairing().Approve(ctx, p.Document.Code, "lea", server.ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4200 * time.Millisecond) // the interval is 5 seconds, counted at 80%
	token, err := c.PollPairing(ctx, p)
	if err != nil || token == nil || token.Bound == nil || !*token.Bound {
		t.Fatalf("poll after approval: %+v %v", token, err)
	}
	n := 0
	for app, err := range c.Apps(ctx, client.ListOptions{PageSize: 3}) {
		if err != nil {
			t.Fatal(err)
		}
		if app.Platform != "switch" {
			t.Fatalf("app %+v", app)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no app read")
	}
	hello, err := c.Handshake(ctx)
	if err != nil || hello.Account.State != "active" || hello.Account.Name == nil || *hello.Account.Name != "lea" || hello.Account.Bound == nil || !*hello.Account.Bound {
		t.Fatalf("handshake %+v %v", hello, err)
	}
}

func TestAFullNonceCacheAnswers429AndForgetsNone(t *testing.T) {
	f, _, clk := private(t, server.Options{})
	token, key := paired(t, f, clk, "library")
	path := "/api/lantern/v1/apps"
	if r := f.signed(key, token, "GET", path, nil, 0, "nonce-first-0000000000"); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	server.SetNonceLimit(f.s, 1) // as if the cache were full of live nonces
	refused := f.signed(key, token, "GET", path, nil, 0, "nonce-second-000000000")
	refused.problem(t, 429, "slow_down")
	if refused.Header.Get("Retry-After") == "" {
		t.Fatal("a 429 without Retry-After")
	}
	// a nonce already taken is still a replay, never forgotten for the new one
	f.signed(key, token, "GET", path, nil, 0, "nonce-first-0000000000").problem(t, 401, "signature_replayed")
	// the window passes: the live nonces expire, and the same request goes
	clk.advance(time.Hour)
	if r := f.signed(key, token, "GET", path, nil, 0, "nonce-second-000000000"); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, r.body)
	}
}
