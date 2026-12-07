// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/discovery"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func TestDiscoveryReply(t *testing.T) {
	f := newFixture(t, server.Options{Name: "Living room shelf"})
	d := server.NewDiscovery(f.s, 8443)
	local := netip.MustParseAddr("192.168.1.20")
	raw := d.Reply(discovery.Request, local)
	if raw == nil {
		t.Fatal("no reply")
	}
	found := discovery.ReadReply(raw, "192.168.1.5")
	if found == nil || found.UID != uid || found.Name != "Living room shelf" || found.Port != 8443 || found.Base != "/api/lantern" || len(found.Versions) != 1 || found.Versions[0] != 1 {
		t.Fatalf("%s %+v", raw, found)
	}
	for name, data := range map[string][]byte{
		"a newer schema": []byte(`{"schema":2,"lantern":"discover"}`),
		"schema 0":       []byte(`{"schema":0,"lantern":"discover"}`),
		"not discover":   []byte(`{"schema":1,"lantern":"server"}`),
		"not an object":  []byte(`[]`),
		"not JSON":       []byte(`hello`),
		"a duplicate":    []byte(`{"schema":1,"schema":1,"lantern":"discover"}`),
		"too big":        []byte(`{"schema":1,"lantern":"discover","x":"` + strings.Repeat("a", 1200) + `"}`),
		"empty":          nil,
	} {
		if d.Reply(data, local) != nil {
			t.Errorf("%s: answered", name)
		}
	}
	// the peers request is answered as any other (SPEC.md § 4.1)
	if d.Reply([]byte(`{"schema":1,"lantern":"discover","peers":true,"x-extra":1}`), local) == nil {
		t.Error("peers: true")
	}
}

func TestDiscoveryOnlyLocalAddresses(t *testing.T) {
	d := server.NewDiscovery(newFixture(t, server.Options{}).s, 443)
	for _, a := range []string{"192.168.1.20", "10.0.0.1", "172.16.5.5", "127.0.0.1", "::1", "fe80::1", "fd00::1", "169.254.1.1", "100.64.1.1", "::ffff:192.168.1.1"} {
		if d.Reply(discovery.Request, netip.MustParseAddr(a)) == nil {
			t.Errorf("%s: local, not answered", a)
		}
	}
	d = server.NewDiscovery(newFixture(t, server.Options{}).s, 443)
	for _, a := range []string{"8.8.8.8", "93.184.216.34", "2001:db8::1", "2606:4700::1", "::ffff:8.8.8.8"} {
		if d.Reply(discovery.Request, netip.MustParseAddr(a)) != nil {
			t.Errorf("%s: not local, answered", a)
		}
	}
}

func TestDiscoveryRate(t *testing.T) {
	d := server.NewDiscovery(newFixture(t, server.Options{}).s, 443)
	ip := netip.MustParseAddr("192.168.1.20")
	answered := 0
	for i := 0; i < 30; i++ {
		if d.Reply(discovery.Request, ip) != nil {
			answered++
		}
	}
	if answered < 1 || answered > 10 {
		t.Fatalf("%d of 30 answered: at most 10 a second to one address (L-4.1-3)", answered)
	}
	if d.Reply(discovery.Request, netip.MustParseAddr("192.168.1.21")) == nil {
		t.Fatal("another address is not limited by the first")
	}
}

func TestDiscoveryOverUDP(t *testing.T) {
	f := newFixture(t, server.Options{})
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP on loopback:", err)
	}
	done := make(chan error, 1)
	go func() { done <- server.NewDiscovery(f.s, 443).Serve(conn) }()
	found, err := discovery.Discover(t.Context(), []string{"127.0.0.1"}, discovery.Options{Port: conn.LocalAddr().(*net.UDPAddr).Port, Timeout: time.Second})
	if err != nil || len(found) != 1 || found[0].UID != uid || found[0].Port != 443 {
		t.Fatalf("%v %v", found, err)
	}
	conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func dnsName(name string) []byte {
	var out []byte
	for _, l := range strings.Split(name, ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func dnsQuery(id uint16, name string, typ uint16) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	q = append(q, dnsName(name)...)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(q, typ), 1)
}

type rr struct {
	name  string
	typ   uint16
	ttl   uint32
	rdata []byte
	msg   []byte
	at    int
}

func dnsName1(t *testing.T, msg []byte, pos int) (string, int) {
	t.Helper()
	var labels []string
	for {
		n := int(msg[pos])
		if n == 0 {
			return strings.Join(labels, "."), pos + 1
		}
		if n&0xC0 == 0xC0 {
			name, _ := dnsName1(t, msg, (n&0x3F)<<8|int(msg[pos+1]))
			return strings.Join(append(labels, name), "."), pos + 2
		}
		labels = append(labels, string(msg[pos+1:pos+1+n]))
		pos += 1 + n
	}
}

// records are the answers and the additional records of a message, and its header.
func records(t *testing.T, msg []byte) (id uint16, questions int, answers, extra []rr) {
	t.Helper()
	id = binary.BigEndian.Uint16(msg)
	questions = int(binary.BigEndian.Uint16(msg[4:]))
	an, ar := int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[10:]))
	if binary.BigEndian.Uint16(msg[2:]) != 0x8400 {
		t.Fatalf("flags %#x", binary.BigEndian.Uint16(msg[2:]))
	}
	pos := 12
	for i := 0; i < questions; i++ {
		_, pos = dnsName1(t, msg, pos)
		pos += 4
	}
	for i := 0; i < an+ar; i++ {
		var r rr
		r.name, pos = dnsName1(t, msg, pos)
		r.typ = binary.BigEndian.Uint16(msg[pos:])
		r.ttl = binary.BigEndian.Uint32(msg[pos+4:])
		n := int(binary.BigEndian.Uint16(msg[pos+8:]))
		r.rdata, r.msg, r.at = msg[pos+10:pos+10+n], msg, pos+10
		pos += 10 + n
		if i < an {
			answers = append(answers, r)
		} else {
			extra = append(extra, r)
		}
	}
	return
}

func txtOf(rdata []byte) map[string]string {
	out := map[string]string{}
	for len(rdata) > 0 {
		n := int(rdata[0])
		k, v, _ := strings.Cut(string(rdata[1:1+n]), "=")
		out[k] = v
		rdata = rdata[1+n:]
	}
	return out
}

func TestDNSSD(t *testing.T) {
	f := newFixture(t, server.Options{Name: "Living room: shelf"})
	d := server.NewDNSSD(f.s, 8443, "nas-box", netip.MustParseAddr("192.168.1.20"))
	if d.Instance() != "Living room- shelf._lantern._tcp.local" {
		t.Fatalf("instance %q", d.Instance())
	}
	// a legacy unicast query, as the conformance suite asks
	reply := d.Answer(dnsQuery(0x4C54, "_lantern._tcp.local", 12), true)
	id, questions, answers, extra := records(t, reply)
	if id != 0x4C54 || questions != 1 || len(answers) != 1 || answers[0].typ != 12 || answers[0].name != "_lantern._tcp.local" {
		t.Fatalf("answers %+v", answers)
	}
	target, _ := dnsName1(t, reply, answers[0].at)
	if target != d.Instance() {
		t.Fatalf("PTR %q", target)
	}
	var srv, txt, a *rr
	for i := range extra {
		switch extra[i].typ {
		case 33:
			srv = &extra[i]
		case 16:
			txt = &extra[i]
		case 1:
			a = &extra[i]
		}
	}
	if srv == nil || txt == nil || a == nil {
		t.Fatalf("additional records %+v", extra)
	}
	if binary.BigEndian.Uint16(srv.rdata[4:]) != 8443 || srv.name != d.Instance() {
		t.Fatalf("SRV %+v", srv)
	}
	host, _ := dnsName1(t, reply, srv.at+6)
	if host != "nas-box.local" || a.name != host || net.IP(a.rdata).String() != "192.168.1.20" {
		t.Fatalf("host %q, A %+v", host, a)
	}
	if got := txtOf(txt.rdata); got["uid"] != uid || got["path"] != "/api/lantern" || got["v"] != "1" || len(got) != 3 {
		t.Fatalf("TXT %v", got)
	}
	for _, r := range append(answers, extra...) {
		if r.ttl > 10 {
			t.Fatalf("a legacy unicast answer's TTL is 10 seconds at most: %d", r.ttl)
		}
	}
	// a multicast query: no id, no question, the real TTLs
	_, questions, answers, _ = records(t, d.Answer(dnsQuery(0, "_lantern._tcp.local", 12), false))
	if questions != 0 || answers[0].ttl != 4500 {
		t.Fatalf("multicast answer: %d questions, ttl %d", questions, answers[0].ttl)
	}
	// the instance and the host, by name (any case), and the meta query
	if _, _, got, _ := records(t, d.Answer(dnsQuery(1, "LIVING ROOM- SHELF._lantern._tcp.local", 33), true)); len(got) != 1 || got[0].typ != 33 {
		t.Fatalf("SRV by name: %+v", got)
	}
	if _, _, got, _ := records(t, d.Answer(dnsQuery(1, "Living room- shelf._lantern._tcp.local", 16), true)); len(got) != 1 || got[0].typ != 16 {
		t.Fatalf("TXT by name: %+v", got)
	}
	if _, _, got, _ := records(t, d.Answer(dnsQuery(1, "nas-box.local", 1), true)); len(got) != 1 || got[0].typ != 1 {
		t.Fatalf("A by name: %+v", got)
	}
	if _, _, got, _ := records(t, d.Answer(dnsQuery(1, "_services._dns-sd._udp.local", 12), true)); len(got) != 1 {
		t.Fatalf("meta: %+v", got)
	}
	// silence: another service, a type nothing answers, a response, nonsense
	for name, msg := range map[string][]byte{
		"another service": dnsQuery(1, "_http._tcp.local", 12),
		"another type":    dnsQuery(1, "_lantern._tcp.local", 16),
		"a response":      append([]byte{0, 1, 0x84, 0}, dnsQuery(1, "_lantern._tcp.local", 12)[4:]...),
		"short":           {1, 2, 3},
		"cut":             dnsQuery(1, "_lantern._tcp.local", 12)[:20],
		"empty":           nil,
	} {
		if d.Answer(msg, true) != nil {
			t.Errorf("%s: answered", name)
		}
	}
	// the announcement and the goodbye
	for _, goodbye := range []bool{false, true} {
		_, _, answers, extra := records(t, d.Announcement(goodbye))
		want := uint32(4500)
		if goodbye {
			want = 0
		}
		if len(answers) != 1 || answers[0].ttl != want || len(extra) != 3 || (goodbye && extra[0].ttl != 0) {
			t.Fatalf("announcement (goodbye %v): %+v %+v", goodbye, answers, extra)
		}
	}
}

func TestDNSSDOverUDP(t *testing.T) {
	f := newFixture(t, server.Options{})
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP on loopback:", err)
	}
	d := server.NewDNSSD(f.s, 443, "", netip.MustParseAddr("127.0.0.1"))
	done := make(chan error, 1)
	go func() { done <- d.Serve(conn, nil) }()
	client, err := net.Dial("udp4", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write(dnsQuery(7, "_lantern._tcp.local", 12)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9000)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if id, _, answers, _ := records(t, buf[:n]); id != 7 || len(answers) != 1 {
		t.Fatalf("%d %+v", id, answers)
	}
	conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDNSSDIPv6(t *testing.T) {
	f := newFixture(t, server.Options{Name: "Shelf"})
	d := server.NewDNSSD(f.s, 8443, "nas-box",
		netip.MustParseAddr("192.168.1.20"),
		netip.MustParseAddr("2001:db8::20"),
		netip.MustParseAddr("fe80::20%eth0"))
	// the addresses of the host, by type: an A question gets the A, an AAAA question both AAAA
	_, _, got, _ := records(t, d.Answer(dnsQuery(1, "nas-box.local", 28), true))
	if len(got) != 2 || got[0].typ != 28 || net.IP(got[0].rdata).String() != "2001:db8::20" || net.IP(got[1].rdata).String() != "fe80::20" {
		t.Fatalf("AAAA by name: %+v", got)
	}
	if _, _, got, _ := records(t, d.Answer(dnsQuery(1, "nas-box.local", 1), true)); len(got) != 1 || got[0].typ != 1 {
		t.Fatalf("A by name: %+v", got)
	}
	// the browse answer and the announcement carry the A and the AAAA records, and the goodbye zeroes them
	_, _, _, extra := records(t, d.Answer(dnsQuery(1, "_lantern._tcp.local", 12), false))
	if kinds(extra) != "33,16,1,28,28" {
		t.Fatalf("additional records: %s", kinds(extra))
	}
	for _, goodbye := range []bool{false, true} {
		_, _, answers, extra := records(t, d.Announcement(goodbye))
		if len(answers) != 1 || kinds(extra) != "33,16,1,28,28" || (goodbye && extra[4].ttl != 0) || (!goodbye && extra[4].ttl != 120) {
			t.Fatalf("announcement (goodbye %v): %+v", goodbye, extra)
		}
	}
}

func kinds(rs []rr) string {
	var out []string
	for _, r := range rs {
		out = append(out, strconv.Itoa(int(r.typ)))
	}
	return strings.Join(out, ",")
}

func TestDNSSDOverUDPIPv6(t *testing.T) {
	f := newFixture(t, server.Options{})
	conn, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 on loopback:", err)
	}
	d := server.NewDNSSD(f.s, 443, "", netip.MustParseAddr("::1"))
	done := make(chan error, 1)
	go func() { done <- d.Serve(conn, nil) }()
	client, err := net.Dial("udp6", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write(dnsQuery(9, "_lantern._tcp.local", 12)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9000)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	id, _, answers, extra := records(t, buf[:n])
	if id != 9 || len(answers) != 1 || kinds(extra) != "33,16,28" || net.IP(extra[2].rdata).String() != "::1" {
		t.Fatalf("%d %+v %+v", id, answers, extra)
	}
	conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDNSSDHostileQueries(t *testing.T) {
	f := newFixture(t, server.Options{Name: "Living room: shelf"})
	d := server.NewDNSSD(f.s, 8443, "nas-box", netip.MustParseAddr("192.168.1.20"))
	// a name over 255 bytes is not answered
	long := strings.Repeat("a", 60)
	if d.Answer(dnsQuery(1, strings.Join([]string{long, long, long, long, long, "local"}, "."), 1), true) != nil {
		t.Fatal("a name of more than 255 bytes was answered")
	}
	// a header that claims thousands of questions is dropped before it allocates
	q := binary.BigEndian.AppendUint16(nil, 1)
	q = append(q, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0)
	q = append(q, bytes.Repeat([]byte{0, 0, 1, 0, 1}, 9000)...)
	if d.Answer(q, true) != nil {
		t.Fatal("a query with 65535 questions was answered")
	}
}
