// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// sealer seals small JSON payloads with an HMAC, so that they come back unchanged or not at all.
type sealer struct{ secret []byte }

func newSealer(secret []byte) *sealer {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			panic("lantern: no randomness: " + err.Error())
		}
	}
	return &sealer{secret}
}

var b64 = base64.RawURLEncoding

func (s *sealer) mac(prefix string, raw []byte) []byte {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(prefix + "."))
	m.Write(raw)
	return m.Sum(nil)[:16]
}

func (s *sealer) seal(prefix string, payload any) string {
	raw, _ := json.Marshal(payload)
	return prefix + "_" + b64.EncodeToString(raw) + "." + b64.EncodeToString(s.mac(prefix, raw))
}

// open is the payload of a token this sealer gave with prefix; an error for any other.
func (s *sealer) open(prefix, token string) ([]byte, error) {
	head, rest, _ := strings.Cut(token, "_")
	body, mac, _ := strings.Cut(rest, ".")
	errForeign := fmt.Errorf("not a token of this server")
	if head != prefix || body == "" || mac == "" || len(token) > 1024 {
		return nil, errForeign
	}
	raw, err := b64.DecodeString(body)
	if err != nil {
		return nil, errForeign
	}
	given, err := b64.DecodeString(mac)
	if err != nil || !hmac.Equal(given, s.mac(prefix, raw)) {
		return nil, errForeign
	}
	return raw, nil
}

// sortKey is the unique sort key of an item of a listing: strings and integers, compared in turn.
// Break ties with the item's id.
type sortKey []any

func (a sortKey) compare(b sortKey) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		switch x := a[i].(type) {
		case string:
			if c := strings.Compare(x, b[i].(string)); c != 0 {
				return c
			}
		case int64:
			y := b[i].(int64)
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		}
	}
	return len(a) - len(b)
}

type page[T any] struct {
	items []T
	next  string // "" on the last page
	total int
}

// cursors give pages of a listing by keyset: the next page starts after the sort key of the last
// item of this one, so that reading while the library changes neither skips nor repeats an item
// (SPEC.md § 6.2). A cursor the server never gave, or gave for another listing, is a 400; an expired
// one, a 410.
type cursors struct {
	sealer   *sealer
	lifetime time.Duration
	now      func() time.Time
}

type cursorPayload struct {
	S string `json:"s"`
	K []any  `json:"k"`
	T int64  `json:"t"`
}

// issued is when a cursor is given, to a sixtieth of its lifetime (a minute for an hour): two
// identical requests in a row give the same page, so the same ETag (SPEC.md § 14).
func (c *cursors) issued() int64 {
	step := max(1, int64(c.lifetime.Seconds())/60)
	return c.now().Unix() / step * step
}

// scope is a listing's identity, from its route and filters: a cursor of another listing is refused.
func scope(parts ...any) string {
	raw, _ := json.Marshal(parts)
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum[:8])
}

func (c *cursors) after(cursor, scope string) (sortKey, *Problem) {
	raw, err := c.sealer.open("c", cursor)
	if err != nil {
		return nil, badRequest("Unknown cursor: one this server never gave.")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var p cursorPayload
	if err := dec.Decode(&p); err != nil || p.S != scope {
		return nil, badRequest("This cursor belongs to another listing.")
	}
	if c.now().Unix()-p.T > int64(c.lifetime.Seconds()) {
		return nil, Gone("Cursor expired: read the list again from its start.")
	}
	key := make(sortKey, 0, len(p.K))
	for _, k := range p.K {
		switch v := k.(type) {
		case string:
			key = append(key, v)
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				return nil, badRequest("Unknown cursor.")
			}
			key = append(key, n)
		}
	}
	return key, nil
}

// paginate is the page of items (in any order) after cursor, of size items at most.
func paginate[T any](c *cursors, items []T, key func(T) sortKey, size int, cursor, scope string) (page[T], *Problem) {
	ordered := slices.Clone(items)
	slices.SortFunc(ordered, func(a, b T) int { return key(a).compare(key(b)) })
	if cursor != "" {
		last, problem := c.after(cursor, scope)
		if problem != nil {
			return page[T]{}, problem
		}
		start := slices.IndexFunc(ordered, func(i T) bool { return key(i).compare(last) > 0 })
		if start < 0 {
			start = len(ordered)
		}
		ordered = ordered[start:]
	}
	out := page[T]{total: len(items)}
	if len(ordered) > size {
		last := key(ordered[size-1])
		out.next = c.sealer.seal("c", cursorPayload{S: scope, K: last, T: c.issued()})
		ordered = ordered[:size]
	}
	out.items = ordered
	return out, nil
}

// pageSize is a listing's page_size (SPEC.md § 6.2): a positive integer, lowered to limit; a 400
// otherwise. Without one, the server's default (within limit).
func pageSize(value string, def, limit int) (int, *Problem) {
	if value == "" {
		return min(def, limit), nil
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, badRequest("page_size is a positive integer.")
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil { // digits only, so too large for an int: lowered to the limit
		return limit, nil
	}
	if n < 1 {
		return 0, badRequest("page_size is a positive integer.")
	}
	return min(n, limit), nil
}
