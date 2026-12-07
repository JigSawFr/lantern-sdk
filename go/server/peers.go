// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Mirrors and peers (SPEC.md § 19): a server offers `peers` when it holds a grant key (Options.GrantKey). A mirror is an
// address an app or a package names in its `mirrors` (the library's own, which names only an address that serves the
// file's exact bytes and holds none of the server's tokens, L-19.2-2); a grant is a signed statement that a peer checks
// without asking anyone, which GET <base>/v1/grants/sha256/{hex} gives for a file the caller may read.

const grantLifetimeMax = 900

// setupPeers reads the options of grants.
func (s *Server) setupPeers(opts Options) error {
	if opts.GrantKey == nil {
		if opts.GrantLifetime != 0 {
			return errors.New("lantern: GrantLifetime needs Options.GrantKey")
		}
		return nil
	}
	if len(opts.GrantKey) != ed25519.PrivateKeySize {
		return errors.New("lantern: GrantKey is an Ed25519 private key (ed25519.NewKeyFromSeed), kept for grants alone (L-19.3-3)")
	}
	s.grantLifetime = opts.GrantLifetime
	if s.grantLifetime == 0 {
		s.grantLifetime = 300
	}
	if s.grantLifetime < 1 || s.grantLifetime > grantLifetimeMax {
		return errors.New("lantern: GrantLifetime is 1 to 900 seconds (SPEC.md § 19.3, L-19.3-2)")
	}
	s.grantKey = opts.GrantKey
	return nil
}

// peersDoc is the handshake's `peers`, the same for every caller (L-19.3-3).
func (s *Server) peersDoc() *lantern.HandshakePeers {
	if s.grantKey == nil {
		return nil
	}
	return &lantern.HandshakePeers{Key: base64.StdEncoding.EncodeToString(s.grantKey.Public().(ed25519.PublicKey)), GrantLifetime: int64(s.grantLifetime)}
}

// fileFor finds the file of that SHA-256 among the apps and the homebrew packages the caller may read (of its
// platform, within its rating cap, SPEC.md § 5.6): its size and the package's `chunks`.
func (s *Server) fileFor(ctx context.Context, r *http.Request, c *caller, platform, sha string) (size int64, chunked, found bool, err error) {
	apps, err := s.apps(r)
	if err != nil {
		return 0, false, false, err
	}
	hide, err := s.hider(r, c)
	if err != nil {
		return 0, false, false, err
	}
	for _, a := range apps {
		if a.SHA256 == sha && (platform == "" || a.Platform == platform) && !hide(a.Platform, a.TitleID) {
			size, found = a.Size, true
			chunked = chunked || a.Chunks != nil
		}
	}
	if source := s.homebrewSource(); source != nil {
		entries, err := source.Homebrew(ctx, nil)
		if err != nil {
			return 0, false, false, err
		}
		for _, e := range entries {
			if (platform != "" && e.Platform != platform) || (c.cap != nil && lantern.HiddenByCap(e.Ratings, c.cap)) {
				continue
			}
			for _, p := range append([]lantern.Package{e.Package}, e.Packages...) {
				if p.SHA256 == sha {
					size, found = p.Size, true
					chunked = chunked || p.Chunks != nil
				}
			}
		}
	}
	return size, chunked, found, nil
}

// handleGrant is GET <base>/v1/grants/sha256/{hex} (SPEC.md § 19.3): a grant for a file the caller may read, 404 for
// any other, as for a file the server does not have (L-19.3-1).
func (s *Server) handleGrant(w http.ResponseWriter, r *http.Request) *Problem {
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	sha := argsOf(r)[0]
	if !lantern.SHA256Pattern.MatchString(sha) {
		return NotFound("A file is named by its SHA-256, lower-case hex.")
	}
	size, _, found, err := s.fileFor(r.Context(), r, callerOf(r), platform, sha)
	if err != nil {
		return s.fail(r, err)
	}
	if !found {
		return NotFound("No such file for this caller.")
	}
	exp := s.now().Unix() + int64(s.grantLifetime)
	grant, err := lantern.SignGrant(s.grantKey, s.uid, sha, size, exp)
	if err != nil {
		return s.fail(r, err)
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, lantern.Grant{Schema: lantern.Schema, SHA256: sha, Size: size, Grant: grant,
		Expires: utc(time.Unix(exp, 0))})
	return nil
}
