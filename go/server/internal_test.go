// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestParseRange(t *testing.T) {
	for _, c := range []struct {
		header      string
		size        int64
		first, last int64
		ok          bool
	}{
		{"bytes=0-9", 100, 0, 9, true},
		{"bytes=90-", 100, 90, 99, true},
		{"bytes=90-200", 100, 90, 99, true},
		{"bytes=-10", 100, 90, 99, true},
		{"bytes=-1000", 100, 0, 99, true},
		{" bytes = 5 - 6 ", 100, 5, 6, true},
		{"bytes=100-", 100, unsatisfiable, 0, true},
		{"bytes=-0", 100, unsatisfiable, 0, true},
		{"bytes=0-", 0, unsatisfiable, 0, true},
		{"bytes=-5", 0, unsatisfiable, 0, true},
		{"bytes=5-4", 100, 0, 0, false},
		{"bytes=0-1,3-4", 100, 0, 0, false},
		{"bytes=-", 100, 0, 0, false},
		{"bytes=a-b", 100, 0, 0, false},
		{"items=0-1", 100, 0, 0, false},
		{"", 100, 0, 0, false},
		{"bytes=0-99999999999999999999999", 100, 0, 99, true},
	} {
		first, last, ok := parseRange(c.header, c.size)
		if ok != c.ok || (ok && (first != c.first || (first != unsatisfiable && last != c.last))) {
			t.Errorf("%q of %d: %d-%d %v, expected %d-%d %v", c.header, c.size, first, last, ok, c.first, c.last, c.ok)
		}
	}
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"bytes=0-9", "bytes=-5", "bytes=5-", "bytes=0-1,2-3", "items=1-2", "bytes=9-1", "bytes=99999999999999999999-"} {
		f.Add(s, int64(100))
	}
	f.Fuzz(func(t *testing.T, header string, size int64) {
		if size < 0 {
			return
		}
		first, last, ok := parseRange(header, size)
		if ok && first != unsatisfiable && (first < 0 || first > last || last >= size) {
			t.Fatalf("%q of %d gives %d-%d", header, size, first, last)
		}
	})
}

func FuzzDiscoveryReply(f *testing.F) {
	s, err := New(emptyLibrary{}, Options{UID: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", Name: "Fuzzed"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"schema":1,"lantern":"discover"}`))
	f.Add([]byte(`{"schema":1,"lantern":"discover","peers":true}`))
	f.Add([]byte(`{"schema":2,"lantern":"discover"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		d := NewDiscovery(s, 443)
		if reply := d.Reply(data, netip.MustParseAddr("192.168.1.2")); len(reply) > 1200 {
			t.Fatalf("a reply of %d bytes", len(reply))
		}
	})
}

func FuzzDNSSDAnswer(f *testing.F) {
	s, err := New(emptyLibrary{}, Options{UID: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", Name: "Fuzzed"})
	if err != nil {
		f.Fatal(err)
	}
	d := NewDNSSD(s, 443, "host", netip.MustParseAddr("192.168.1.2"))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 8, '_', 'l', 'a', 'n', 't', 'e', 'r', 'n', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 12, 0, 1})
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 12, 0, 1}) // a pointer to itself
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = d.Answer(data, true)
		_ = d.Answer(data, false)
	})
}

func FuzzMissingBody(f *testing.F) {
	s, err := New(emptyLibrary{}, Options{UID: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", Name: "Fuzzed"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(`{"schema":1,"installed":[{"app_id":"0100AB1200010000","version_code":0}],"want":["update","dlc"],"formats":["nsp"],"satisfies":[]}`)
	f.Add(`{"schema":1,"installed":[],"want":["base"]}`)
	f.Add(`{"schema":1,"installed":null,"want":null}`)
	f.Fuzz(func(t *testing.T, body string) {
		req := httptest.NewRequest("POST", "/api/lantern/v1/apps/missing", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Lantern-Platform", "switch")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("%d for %q", rec.Code, body)
		}
		if rec.Code != http.StatusOK && rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("%d without a problem document for %q", rec.Code, body)
		}
	})
}

func FuzzQuery(f *testing.F) {
	s, err := New(emptyLibrary{}, Options{UID: "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", Name: "Fuzzed"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("page_size=2&sort=added&q=a")
	f.Add("cursor=c_abc.def")
	f.Fuzz(func(t *testing.T, raw string) {
		req, err := http.NewRequest("GET", "/api/lantern/v1/apps", nil)
		if err != nil {
			return
		}
		req.URL.RawQuery = raw
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("%d for %q", rec.Code, raw)
		}
	})
}

func TestAdvertisable(t *testing.T) {
	for addr, want := range map[string]bool{
		"192.168.1.20": true, "10.0.0.1": true, "2001:db8::1": true, "fd00::1": true,
		"fe80::1": true, "::ffff:192.168.1.2": true,
		"127.0.0.1": false, "::1": false, "169.254.3.4": false, "0.0.0.0": false, "::": false,
		"224.0.0.251": false, "ff02::fb": false,
	} {
		if got := advertisable(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestGroupV6(t *testing.T) {
	g := groupV6("eth0")
	if g.IP.String() != "ff02::fb" || g.Port != 5353 || g.Zone != "eth0" {
		t.Fatalf("%+v", g)
	}
	if mdnsV6.Zone != "" {
		t.Fatal("the shared group must stay without a zone")
	}
}
