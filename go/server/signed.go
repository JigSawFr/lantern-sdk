// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Signed requests (SPEC.md § 5.4, RFC 9421), as a server checks them: the strict form of
// Signature-Input and Signature, the signature base, the window of `created`, and the nonces taken.

// headerLimit is the largest Signature-Input or Signature (SPEC.md § 13).
const headerLimit = 1024

var (
	signatureInput = regexp.MustCompile(`^lantern=\(((?:"[a-z@-]+")(?: "[a-z@-]+")*)\);created=([0-9]{1,12});` +
		`nonce="([A-Za-z0-9_-]{22,64})";keyid="([A-Za-z0-9_-]{43})";alg="ed25519"$`)
	signatureValue = regexp.MustCompile(`^lantern=:([A-Za-z0-9+/]{86}==):$`)
)

// nonces are the nonces taken, per key, for twice the window: none is taken twice within it (L-5.4-9).
// Bounded: the expired go first, and past limit live ones a new nonce is refused, never one evicted
// before its time.
type nonces struct {
	mu    sync.Mutex
	keep  time.Duration
	limit int
	// perKey is what one key may hold of the limit: three quarters of it, so that a device that signs
	// without end cannot leave the others a 429
	perKey int
	held   map[string]int
	seen   map[[2]string]time.Time
	order  []nonceEntry // oldest first: every nonce is kept as long as another, so the expired are at the front
	head   int
}

type nonceEntry struct {
	key   [2]string
	until time.Time
}

func newNonces(skew time.Duration) *nonces {
	return &nonces{keep: 2 * skew, limit: 200000, perKey: 150000, held: map[string]int{}, seen: map[[2]string]time.Time{}}
}

type nonceTake int

const (
	nonceTaken    nonceTake = iota // the first time
	nonceReplayed                  // taken within the window already
	nonceFull                      // limit live nonces are kept: this one is not taken, the caller says 429
)

func (n *nonces) take(keyID, nonce string, now time.Time) nonceTake {
	n.mu.Lock()
	defer n.mu.Unlock()
	for n.head < len(n.order) && !n.order[n.head].until.After(now) {
		delete(n.seen, n.order[n.head].key)
		if owner := n.order[n.head].key[0]; n.held[owner] <= 1 {
			delete(n.held, owner)
		} else {
			n.held[owner]--
		}
		n.order[n.head] = nonceEntry{}
		n.head++
	}
	if n.head > 1024 && n.head*2 > len(n.order) { // give the front back
		n.order = append([]nonceEntry(nil), n.order[n.head:]...)
		n.head = 0
	}
	key := [2]string{keyID, nonce}
	if _, ok := n.seen[key]; ok {
		return nonceReplayed
	}
	if len(n.seen) >= n.limit || n.held[keyID] >= n.perKey {
		return nonceFull
	}
	n.held[keyID]++
	until := now.Add(n.keep)
	n.seen[key] = until
	n.order = append(n.order, nonceEntry{key, until})
	return nonceTaken
}

// signatureProblem is the 401 of a signature (SPEC.md § 5.4), with the challenge and Accept-Signature
// (L-5.4-10).
func signatureProblem(code, detail string, withToken, withBody bool, keyID string) *Problem {
	titles := map[string]string{"signature_required": "Signature required", "signature_invalid": "Signature invalid",
		"signature_expired": "Signature expired", "signature_replayed": "Signature replayed"}
	challenge := `Bearer realm="lantern"`
	if withToken {
		challenge += `, error="invalid_token"`
	}
	wanted := make([]string, 0, 4)
	for _, c := range lantern.SignedComponents(withToken, withBody) {
		wanted = append(wanted, `"`+c+`"`)
	}
	accept := lantern.SignatureLabel + "=(" + strings.Join(wanted, " ") + ")"
	if keyID != "" {
		accept += `;keyid="` + keyID + `"`
	}
	accept += `;alg="` + lantern.SignatureAlg + `"`
	p := NewProblem(401, code, detail)
	p.Title = titles[code]
	p.Header = http.Header{"Www-Authenticate": {challenge}, "Accept-Signature": {accept}}
	return p
}

// scheme is the scheme the request came by: https over TLS, else the one the application says (a
// proxy that ends TLS), else http.
func (s *Server) scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if s.schemeName != "" {
		return s.schemeName
	}
	return "http"
}

// targetURI is `@target-uri` of the request as received: the scheme, the Host header and the request
// target as sent.
func (s *Server) targetURI(r *http.Request) (string, error) {
	target := r.RequestURI
	if target == "" || !strings.HasPrefix(target, "/") {
		target = r.URL.RequestURI()
	}
	return lantern.ReceivedURI(s.scheme(r), r.Host, target)
}

// body reads the request's body once, up to bodyLimit, and puts it back for the handler.
func (s *Server) readBody(r *http.Request) ([]byte, *Problem) {
	return readBodyUpTo(r, s.signedBodyLimit(r))
}

// signedBodyLimit is how much of a body a signature covers at most: a document's 1 MiB, or, on the routes that take
// a save or a chunk of one, what they take.
func (s *Server) signedBodyLimit(r *http.Request) int64 {
	if s.saves != nil && (r.Method == http.MethodPost || r.Method == http.MethodPatch) &&
		(strings.HasPrefix(r.URL.Path, s.base+"/v1/saves/") || strings.HasPrefix(r.URL.Path, s.base+"/v1/uploads/")) {
		return max(s.saveLimits.Body, s.saveLimits.Chunk)
	}
	return int64(bodyLimit)
}

func readBodyUpTo(r *http.Request, limit int64) ([]byte, *Problem) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if r.ContentLength > limit {
		return nil, NewProblem(413, "too_large", "At most "+strconv.FormatInt(limit, 10)+" bytes here.")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, badRequest("The body could not be read.")
	}
	if int64(len(body)) > limit {
		return nil, NewProblem(413, "too_large", "At most "+strconv.FormatInt(limit, 10)+" bytes here.")
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// verifySignature checks the signature of r by public (32 bytes), in the order of SPEC.md § 5.4
// (L-5.4-6), then the body against its Content-Digest (422 `digest_mismatch`). withToken is whether
// the request carries a token: a poll of a keyed pairing does not.
func (s *Server) verifySignature(r *http.Request, public []byte, withToken bool) *Problem {
	body, p := s.readBody(r)
	if p != nil {
		return p
	}
	withBody := len(body) > 0
	keyID := lantern.KeyID(public)
	refuse := func(code, detail string) *Problem { return signatureProblem(code, detail, withToken, withBody, keyID) }
	input, value := r.Header.Get("Signature-Input"), r.Header.Get("Signature")
	if input == "" || value == "" {
		return refuse("signature_required", "This token is bound to a device key: sign the request (Signature-Input, Signature).")
	}
	if len(input) > headerLimit || len(value) > headerLimit {
		return refuse("signature_invalid", "Signature-Input and Signature are 1 KiB at most.")
	}
	input, value = strings.TrimSpace(input), strings.TrimSpace(value)
	in, sig := signatureInput.FindStringSubmatch(input), signatureValue.FindStringSubmatch(value)
	if in == nil || sig == nil {
		return refuse("signature_invalid", "Signature-Input or Signature is not of the form SPEC.md § 5.4 gives (the label lantern alone, its parameters in their order).")
	}
	covered := strings.Split(strings.ReplaceAll(in[1], `"`, ""), " ")
	want := lantern.SignedComponents(withToken, withBody)
	if !equal(covered, want) {
		return refuse("signature_invalid", "The signature covers "+strings.Join(covered, " ")+", not "+strings.Join(want, " ")+".")
	}
	digest := r.Header.Get("Content-Digest")
	if withBody && digest == "" {
		return refuse("signature_invalid", "A signed request with a body carries its Content-Digest.")
	}
	if in[4] != keyID {
		return refuse("signature_invalid", "keyid is not this token's key.")
	}
	uri, err := s.targetURI(r)
	if err != nil {
		return badRequest("No Host this server can read.")
	}
	var authorization, bodyDigest *string
	if withToken {
		a := r.Header.Get("Authorization")
		authorization = &a
	}
	if withBody {
		bodyDigest = &digest
	}
	message := lantern.SignatureBase(r.Method, uri, authorization, bodyDigest, input[len(lantern.SignatureLabel)+1:])
	raw, err := base64.StdEncoding.DecodeString(sig[1])
	if err != nil || !lantern.VerifyEd25519(public, []byte(message), raw) {
		return refuse("signature_invalid", "The signature does not verify over the signature base of SPEC.md § 5.4.")
	}
	created, _ := strconv.ParseInt(in[2], 10, 64)
	now := s.now()
	if diff := created - now.Unix(); diff > int64(s.skew/time.Second) || -diff > int64(s.skew/time.Second) {
		return refuse("signature_expired", "created is "+strconv.FormatInt(diff, 10)+" s from this server's clock; take its Date, and sign within "+
			strconv.FormatInt(int64(s.skew/time.Second), 10)+" s of it.")
	}
	switch s.nonces.take(in[4], in[3], now) {
	case nonceReplayed:
		return refuse("signature_replayed", "This nonce was taken already: a new one for each request.")
	case nonceFull:
		return slowDown(time.Second, "Too many signed requests are being tracked; try again in a moment.")
	}
	if withBody {
		announced := lantern.DigestSHA256(digest)
		if announced == "" {
			return badRequest("Content-Digest gives no sha-256 this server reads.")
		}
		if announced != lantern.SHA256Hex(body) {
			return NewProblem(422, "digest_mismatch", "The body does not match its Content-Digest.")
		}
	}
	return nil
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
