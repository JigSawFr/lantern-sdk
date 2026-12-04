// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/JigSawFr/lantern-sdk/go/internal/demo"
	"github.com/JigSawFr/lantern-sdk/go/internal/testutil"
	"github.com/JigSawFr/lantern-sdk/go/server"
)

// LEVELS are the conformance levels the demo server reaches (SPEC.md § 17), to a caller with a token that may read
// cheat sets: tools/site_data.py reads them from here for the site. Anonymously, it reaches ANONYMOUS_LEVELS.
const LEVELS = "Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas"

const anonymousLevels = "Lantern Core +titles +homebrew +peers +deltas"

// required are the checks of what the server offers: each must pass, not be skipped.
var required = []string{
	"handshake.well-known", "handshake.v1", "handshake.anonymous", "handshake.platforms", "auth.unknown-token",
	"auth.unknown-handshake", "auth.basic-refused", "apps.first-page", "apps.pages.name", "apps.pages.added",
	"apps.pages.release", "apps.sha256", "apps.platforms", "apps.page-size", "apps.bad-cursor", "apps.filters",
	"apps.etag", "apps.search", "apps.empty", "apps.format", "platforms.filter", "platforms.query", "platforms.unknown",
	"platforms.bad-name", "missing.no-platform", "missing.installed", "missing.up-to-date", "missing.base",
	"missing.malformed", "missing.formats", "missing.satisfies", "missing.arrays", "missing.includes", "files.whole",
	"files.ranges", "files.unsatisfiable", "files.unknown", "files.if-range", "compression.etag", "compression.files",
	"caching.not-modified", "cors.preflight", "cors.max-age", "cors.responses", "cors.other-origin", "cors.credentials",
	"changes.token", "changes.bad-token", "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit",
	"titles.changes", "titles.bad-token", "homebrew.pages", "homebrew.entries", "homebrew.manifests", "homebrew.kinds",
	"homebrew.filters", "homebrew.requires", "homebrew.ports", "homebrew.packages", "homebrew.signatures",
	"homebrew.updates", "homebrew.updates-platform", "homebrew.unknown", "homebrew.ambiguous",
	"routes.paths", "routes.head", "routes.content-type", "routes.query-twice", "routes.query-lenient",
	"values.i-json-refused", "schema.refused.library", "errors.unknown-route", "errors.problem", "errors.never-200",
	"discovery.reply", "discovery.rate", "discovery.dns-sd", "platforms.web", "budget.cold-start",
	"peers.handshake", "peers.grant", "peers.mirrors", "peers.mirrors-fetch", "values.hex-case", "deltas.index",
	"cache.immutable", "deltas.cut", "deltas.route", "deltas.update",
}

// eventChecks and syncChecks are the checks of the events and the sync data, which need an account's token (an event of
// their own is a request or a wish).
var eventChecks = []string{"events.stream", "events.resume", "events.bad-token", "events.heartbeat", "events.limit", "events.revoked", "events.long-poll"}
var syncChecks = []string{"sync.overview", "sync.write", "sync.future", "sync.if-match", "sync.generation", "sync.installed", "sync.malformed", "sync.limits"}

// The specification's conformance suite (spec/conformance/run.py) against the demo server, anonymously, over
// loopback: the whole of it passes, nothing the server offers is skipped, and the levels reached are LEVELS.
// It needs a Python with `jsonschema` and `referencing` (spec/tools/requirements.txt): LANTERN_PYTHON names
// it, and the test is skipped without it.
func TestConformance(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}}, false, anonymousLevels, required, nil)
}

// cheatChecks are the checks of the cheat sets, which need a token that may read them and write them.
var cheatChecks = []string{"cheats.sets", "cheats.text", "cheats.unknown", "cheats.write-cycle"}

// keptChecks are the checks of the saves, the requests and the administration, which an account's token reaches;
// writeChecks the ones that need --admin-writes.
var keptChecks = []string{
	"saves.limits", "saves.list", "saves.no-platform", "saves.upload", "saves.read", "saves.upload-digest",
	"saves.upload-too-large", "saves.single", "saves.cleanup", "e2e.upload", "requests.list", "requests.create",
	"requests.delete", "admin.refused", "admin.users", "admin.pairings", "admin.rating-cap", "admin.refuse",
	"admin.devices", "admin.invitations", "admin.requests", "invitations.rate-limit", "schema.refused.saves",
	"schema.refused.requests",
}
var writeChecks = []string{"admin.users-write", "admin.users-delete"}

// pairingChecks are the checks that a server which pairs adds: its codes, the page they open, the polls, the
// keys and the signatures of requests.
var pairingChecks = []string{
	"pairing.offered", "pairing.code", "pairing.verify-complete", "pairing.waiting", "pairing.slow-down",
	"pairing.unknown", "pairing.key", "pairing.rate-limit", "handshake.auth", "signatures.unsigned",
	"signatures.invalid", "signatures.stale", "signatures.replayed", "signatures.digest",
	"signatures.accept-signature",
}

// A private server: the library for a device whose token is bound to its key only, and pairing for everyone. The
// suite calls with the token and signs every request with the key, and asks for codes without either.
func TestConformancePrivate(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, CheatWrites: true}, true, LEVELS, slices.Concat(required, pairingChecks, cheatChecks, keptChecks, writeChecks, eventChecks, syncChecks), []string{"--admin-writes"})
}

// A public server that pairs too: the library for everyone, pairing for what lies beyond.
func TestConformancePublicPairing(t *testing.T) {
	runSuite(t, server.Options{CORSOrigins: []string{demo.Origin}, Public: true, CheatWrites: true}, true,
		LEVELS, slices.Concat(required, pairingChecks, cheatChecks, keptChecks, eventChecks, syncChecks), nil)
}

// runSuite serves the demo library with opts, with accounts when withAccounts (a token bound to its key is given
// to the suite), and runs the suite against it.
func runSuite(t *testing.T, opts server.Options, withAccounts bool, levels string, expected []string, extra []string) {
	t.Helper()
	python := os.Getenv("LANTERN_PYTHON")
	if python == "" {
		t.Skip("LANTERN_PYTHON is not set: no conformance suite to run")
	}
	suite := filepath.Join(testutil.SpecDir(t), "conformance", "run.py")
	// a mirror (SPEC.md § 19.2): another server of the same bytes, whose address the Android app names
	mirror, err := demo.NewMirror()
	if err != nil {
		t.Fatal(err)
	}
	mirrorMux := http.NewServeMux()
	for _, p := range mirror.Server.Patterns() {
		mirrorMux.Handle(p, mirror.Server)
	}
	mirrorServer := httptest.NewServer(mirrorMux)
	defer mirrorServer.Close()
	lib, err := demo.LibraryWith(mirror.URL(mirrorServer.URL))
	if err != nil {
		t.Fatal(err)
	}
	opts.UID, opts.Name, opts.Base, opts.Motd = demo.UID, "Demo shelf", demo.Base, "A fictional library, for tests."
	demo.Serve(&opts, withAccounts)
	args := []string{suite, "--fetch-mirrors"}
	if withAccounts {
		accounts, creds, err := demo.Accounts()
		if err != nil {
			t.Fatal(err)
		}
		opts.Accounts = accounts
		opts.Saves, opts.EncryptedSaves, opts.Requests = server.NewMemorySaves(), true, server.NewMemoryRequests()
		keyFile := filepath.Join(t.TempDir(), "device.key")
		if err := os.WriteFile(keyFile, []byte(creds.Key.SeedBase64()), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--token", creds.Token, "--key", keyFile)
	}
	s, err := server.New(lib, opts)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, p := range s.Patterns() {
		mux.Handle(p, s)
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()
	defer s.Shutdown() // the streams end, so that the test server can close
	port, _ := strconv.Atoi(ts.URL[strings.LastIndex(ts.URL, ":")+1:])

	udp := func(h func(net.PacketConn)) int {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Skip("no UDP on loopback:", err)
		}
		t.Cleanup(func() { conn.Close() })
		go h(conn)
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	discoveryPort := udp(func(c net.PacketConn) { _ = server.NewDiscovery(s, port).Serve(c) })
	dnssdPort := udp(func(c net.PacketConn) {
		_ = server.NewDNSSD(s, port, "demo-host", netip.MustParseAddr("127.0.0.1")).Serve(c, nil)
	})

	args = append(args, ts.URL+"/", "--origin", demo.Origin,
		"--discover", "127.0.0.1", "--discover-port", strconv.Itoa(discoveryPort),
		"--dns-sd", "127.0.0.1:"+strconv.Itoa(dnssdPort))
	args = append(args, extra...)
	cmd := exec.Command(python, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the suite: %v\n%s\n%s", err, grepFails(out.String()), tail(out.String(), 20))
		}
	case <-time.After(3 * time.Minute):
		_ = cmd.Process.Kill()
		t.Fatalf("the suite did not end:\n%s", tail(out.String(), 30))
	}
	report := out.String()
	t.Log("\n" + tail(report, 20))
	if m := regexp.MustCompile(`(\d+) passed, (\d+) failed`).FindStringSubmatch(report); m == nil || m[2] != "0" {
		t.Fatalf("the suite's count: %v\n%s", m, grepFails(report))
	}
	for _, id := range expected {
		if !regexp.MustCompile(`(?m)^PASS\s+§ \S+\s+` + regexp.QuoteMeta(id) + `\s`).MatchString(report) {
			t.Errorf("%s did not pass:\n%s", id, grep(report, id))
		}
	}
	if m := regexp.MustCompile(`(?m)^Levels reached \([^)]*\): (.*)$`).FindStringSubmatch(report); m == nil || m[1] != levels {
		t.Errorf("the levels reached are not %q:\n%s", levels, tail(report, 14))
	}
}

func grepFails(report string) string {
	var out []string
	lines := strings.Split(report, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "FAIL") {
			out = append(out, lines[i:min(i+3, len(lines))]...)
		}
	}
	return strings.Join(out, "\n")
}

func tail(s string, lines int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func grep(s, word string) string {
	var out []string
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.Contains(l, word) {
			out = append(out, lines[i:min(i+2, len(lines))]...)
		}
	}
	return strings.Join(out, "\n")
}
