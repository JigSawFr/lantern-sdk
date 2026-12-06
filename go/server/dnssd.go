// SPDX-License-Identifier: MIT

package server

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// DNS-SD (RFC 6763) over multicast DNS (RFC 6762): the server advertises itself as `_lantern._tcp`
// with the TXT keys uid, path and v (SPEC.md § 4.1, L-4.1-4), with the standard library alone. It
// answers the queries of a client browsing for the service, multicast or unicast, announces itself
// when it starts and says goodbye when it stops. It does not probe for a name already taken (a
// second server of the same name on the network would answer for it too): name each server.

const (
	// ServiceType is the DNS-SD service type of servers.
	ServiceType = "_lantern._tcp.local"
	metaService = "_services._dns-sd._udp.local"
	mdnsPort    = 5353
	ttlShared   = 4500 // PTR
	ttlHost     = 120  // SRV, TXT, A, AAAA
	cacheFlush  = 0x8000
)

var (
	mdnsV4 = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: mdnsPort}
	mdnsV6 = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: mdnsPort}
)

const (
	typeA, typePTR, typeTXT, typeAAAA, typeSRV, typeANY = 1, 12, 16, 28, 33, 255
)

// DNSSD advertises a Server with DNS-SD.
type DNSSD struct {
	instance string // the instance's label
	host     string // the host's name, without .local
	port     uint16
	txt      []string
	addrs    []netip.Addr
}

// portOf is p as a port number, or 0 when it is outside 1..65535.
func portOf(p int) uint16 {
	if p < 1 || p > math.MaxUint16 {
		return 0
	}
	return uint16(p)
}

// NewDNSSD is the advertisement of s, which answers HTTPS on httpsPort, at addrs (the addresses of
// the host's interfaces when none are given). host names the machine (its host name when empty).
func NewDNSSD(s *Server, httpsPort int, host string, addrs ...netip.Addr) *DNSSD {
	if host == "" {
		host, _ = os.Hostname()
	}
	d := &DNSSD{
		instance: label(s.name, "Lantern"), host: label(strings.NewReplacer(" ", "-").Replace(host), "lantern-"+s.uid[:8]),
		port: portOf(httpsPort), addrs: addrs,
		txt: []string{"uid=" + s.uid, "path=" + s.base, "v=1"},
	}
	return d
}

// label is a DNS label made from a name: letters, digits, spaces and hyphens, 63 bytes at most.
func label(name, fallback string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '-') || r >= 0x80 {
			if b.Len()+len(string(r)) > 63 {
				break
			}
			b.WriteRune(r)
		} else if b.Len() < 63 {
			b.WriteByte('-')
		}
	}
	if out := strings.TrimSpace(b.String()); out != "" {
		return out
	}
	return fallback
}

// Instance is the instance's full name: `<name>._lantern._tcp.local`.
func (d *DNSSD) Instance() string { return d.instance + "." + ServiceType }

func (d *DNSSD) hostName() string { return d.host + ".local" }

// ErrNoAddress is what Serve says of a host with no address to advertise.
var ErrNoAddress = errors.New("lantern: no address to advertise")

func encodeName(name string) []byte {
	var out []byte
	// the instance label may hold a dot only as text: split the service part off
	labels := splitName(name)
	for _, l := range labels {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

// splitName splits a name into labels at its dots, but not the dots of an instance's label (which
// has none: label() turns them into hyphens).
func splitName(name string) []string { return strings.Split(strings.TrimSuffix(name, "."), ".") }

const (
	maxTXTString = 255 // one TXT character-string (RFC 6763 § 6.1)
	maxNameBytes = 255 // a wire name (RFC 1035 § 2.3.4)
	maxQuestions = 32  // far above a real browse query; bounds what a hostile packet allocates
)

type record struct {
	name   string
	typ    uint16
	class  uint16
	ttl    uint32
	rdata  []byte
	unique bool
}

func (d *DNSSD) ptr() record {
	return record{name: ServiceType, typ: typePTR, class: 1, ttl: ttlShared, rdata: encodeName(d.Instance())}
}

func (d *DNSSD) srv() record {
	r := make([]byte, 6)
	binary.BigEndian.PutUint16(r[4:], d.port)
	return record{name: d.Instance(), typ: typeSRV, class: 1, ttl: ttlHost, rdata: append(r, encodeName(d.hostName())...), unique: true}
}

func (d *DNSSD) txtRecord() record {
	var r []byte
	for _, s := range d.txt {
		if len(s) > maxTXTString { // a length byte holds 255: a longer entry would corrupt the record, so it is left out
			continue
		}
		r = append(r, byte(len(s)))
		r = append(r, s...)
	}
	return record{name: d.Instance(), typ: typeTXT, class: 1, ttl: ttlHost, rdata: r, unique: true}
}

func (d *DNSSD) addresses() []record {
	var out []record
	for _, a := range d.addrs {
		a = a.Unmap()
		t := uint16(typeAAAA)
		if a.Is4() {
			t = typeA
		}
		out = append(out, record{name: d.hostName(), typ: t, class: 1, ttl: ttlHost, rdata: a.AsSlice(), unique: true})
	}
	return out
}

func (r record) marshal() []byte {
	out := encodeName(r.name)
	class := r.class
	if r.unique {
		class |= cacheFlush
	}
	out = binary.BigEndian.AppendUint16(out, r.typ)
	out = binary.BigEndian.AppendUint16(out, class)
	out = binary.BigEndian.AppendUint32(out, r.ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(r.rdata)))
	return append(out, r.rdata...)
}

type question struct {
	name  string
	typ   uint16
	class uint16
	raw   []byte
}

// readName reads a name at pos (compression pointers followed) and gives the position after it.
func readName(msg []byte, pos int) (string, int, error) {
	var labels []string
	end, hops, total := -1, 0, 0
	for {
		if pos >= len(msg) {
			return "", 0, errors.New("short")
		}
		n := int(msg[pos])
		switch {
		case n == 0:
			if end < 0 {
				end = pos + 1
			}
			return strings.Join(labels, "."), end, nil
		case n&0xC0 == 0xC0:
			if pos+1 >= len(msg) || hops > 16 {
				return "", 0, errors.New("bad pointer")
			}
			if end < 0 {
				end = pos + 2
			}
			pos = (n&0x3F)<<8 | int(msg[pos+1])
			hops++
		case n&0xC0 != 0:
			return "", 0, errors.New("bad label")
		default:
			if pos+1+n > len(msg) {
				return "", 0, errors.New("short")
			}
			if total += 1 + n; total > maxNameBytes {
				return "", 0, errors.New("name too long")
			}
			labels = append(labels, string(msg[pos+1:pos+1+n]))
			pos += 1 + n
		}
	}
}

// parseQuery is the questions of a DNS query; ok is false for anything else (a response, a
// message that is not one).
func parseQuery(msg []byte) (id uint16, questions []question, ok bool) {
	if len(msg) < 12 {
		return 0, nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 != 0 || flags>>11&0xF != 0 { // a response, or not a standard query
		return 0, nil, false
	}
	count := int(binary.BigEndian.Uint16(msg[4:]))
	if count > maxQuestions {
		return 0, nil, false
	}
	pos := 12
	for i := 0; i < count; i++ {
		start := pos
		name, next, err := readName(msg, pos)
		if err != nil || next+4 > len(msg) {
			return 0, nil, false
		}
		questions = append(questions, question{
			name: name, typ: binary.BigEndian.Uint16(msg[next:]), class: binary.BigEndian.Uint16(msg[next+2:]) & 0x7FFF,
			raw: msg[start : next+4],
		})
		pos = next + 4
	}
	return binary.BigEndian.Uint16(msg), questions, true
}

// Answer is the response to a DNS query, or nil to stay silent. A query from a port other than 5353
// (legacy unicast, RFC 6762 § 6.7) is answered with its id and its questions, to its sender; one from
// the multicast port with neither (legacy is true for the first).
func (d *DNSSD) Answer(query []byte, legacy bool) []byte {
	id, questions, ok := parseQuery(query)
	if !ok {
		return nil
	}
	var answers, extra []record
	add := func(list *[]record, rs ...record) {
		*list = append(*list, rs...)
	}
	for _, q := range questions {
		if q.class != 1 && q.class != typeANY {
			continue
		}
		wants := func(t uint16) bool { return q.typ == t || q.typ == typeANY }
		switch strings.ToLower(q.name) {
		case ServiceType:
			if wants(typePTR) {
				add(&answers, d.ptr())
				add(&extra, d.srv(), d.txtRecord())
				add(&extra, d.addresses()...)
			}
		case strings.ToLower(d.Instance()):
			if wants(typeSRV) {
				add(&answers, d.srv())
				add(&extra, d.addresses()...)
			}
			if wants(typeTXT) {
				add(&answers, d.txtRecord())
			}
		case strings.ToLower(d.hostName()):
			for _, r := range d.addresses() {
				if wants(r.typ) {
					add(&answers, r)
				}
			}
		case metaService:
			if wants(typePTR) {
				add(&answers, record{name: metaService, typ: typePTR, class: 1, ttl: ttlShared, rdata: encodeName(ServiceType)})
			}
		}
	}
	if len(answers) == 0 {
		return nil
	}
	return d.message(id, legacy, questions, answers, extra, ttlHost)
}

func (d *DNSSD) message(id uint16, legacy bool, questions []question, answers, extra []record, _ uint32) []byte {
	head := make([]byte, 12)
	if legacy {
		binary.BigEndian.PutUint16(head, id)
		binary.BigEndian.PutUint16(head[4:], uint16(len(questions)))
	}
	binary.BigEndian.PutUint16(head[2:], 0x8400) // a response, authoritative
	binary.BigEndian.PutUint16(head[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(head[10:], uint16(len(extra)))
	out := head
	if legacy {
		for _, q := range questions {
			out = append(out, q.raw...)
		}
	}
	for _, r := range answers {
		if legacy && r.ttl > 10 {
			r.ttl = 10 // legacy unicast answers carry a TTL of 10 seconds at most (RFC 6762 § 6.7)
		}
		out = append(out, r.marshal()...)
	}
	for _, r := range extra {
		if legacy && r.ttl > 10 {
			r.ttl = 10
		}
		out = append(out, r.marshal()...)
	}
	return out
}

// announcement is the unsolicited response sent when the server starts (ttl > 0) or stops (a goodbye,
// ttl 0).
func (d *DNSSD) announcement(goodbye bool) []byte {
	answers := []record{d.ptr()}
	extra := append([]record{d.srv(), d.txtRecord()}, d.addresses()...)
	if goodbye {
		answers[0].ttl = 0
		for i := range extra {
			extra[i].ttl = 0
		}
	}
	return d.message(0, false, nil, answers, extra, 0)
}

// Serve answers on conn (a socket joined to the multicast group, or any UDP socket for unicast
// queries) until it is closed. It announces itself on start through announce, when not nil (the
// groups to announce to), and says goodbye the same way when conn closes. An IPv6 group in announce
// needs its zone (the interface) to be sent on a host with several: ListenAndServe does that.
func (d *DNSSD) Serve(conn net.PacketConn, announce []net.Addr) error {
	return d.serve(conn, announce, "")
}

// serve is Serve for a socket of the interface zone ("" for any): the multicast replies to an IPv6
// query go to ff02::fb on that interface.
func (d *DNSSD) serve(conn net.PacketConn, announce []net.Addr, zone string) error {
	for _, to := range announce {
		_, _ = conn.WriteTo(d.announcement(false), to)
	}
	defer func() {
		for _, to := range announce {
			_, _ = conn.WriteTo(d.announcement(true), to)
		}
	}()
	buf := make([]byte, 9000)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		udp, isUDP := from.(*net.UDPAddr)
		legacy := !isUDP || udp.Port != mdnsPort
		reply := d.Answer(buf[:n], legacy)
		if reply == nil {
			continue
		}
		if legacy {
			_, _ = conn.WriteTo(reply, from)
		} else if udp.IP.To4() != nil {
			_, _ = conn.WriteTo(reply, mdnsV4)
		} else {
			_, _ = conn.WriteTo(reply, groupV6(zone))
		}
	}
}

// groupV6 is ff02::fb on the interface named zone (any, when empty).
func groupV6(zone string) *net.UDPAddr {
	return &net.UDPAddr{IP: mdnsV6.IP, Port: mdnsPort, Zone: zone}
}

// ListenAndServe joins the multicast groups (224.0.0.251 and ff02::fb) on the interfaces that have
// them and advertises until stop is closed. Each interface advertises its own addresses (IPv4 and
// IPv6, a link-local one included: it is only good on that link); NewDNSSD's addrs, when given,
// are advertised on all of them. A host without IPv6 is advertised on IPv4 alone.
func (d *DNSSD) ListenAndServe(stop <-chan struct{}) error {
	ifaces, _ := net.Interfaces()
	var conns []*net.UDPConn
	var wg sync.WaitGroup
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		ifi := ifi
		per := *d
		if len(d.addrs) == 0 {
			per.addrs = interfaceAddresses(&ifi)
		}
		if len(per.addrs) == 0 {
			continue
		}
		join := func(network string, group *net.UDPAddr, to net.Addr, zone string) {
			c, err := net.ListenMulticastUDP(network, &ifi, group)
			if err != nil {
				return
			}
			conns = append(conns, c)
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = per.serve(c, []net.Addr{to}, zone)
			}()
		}
		join("udp4", mdnsV4, mdnsV4, "")
		join("udp6", mdnsV6, groupV6(ifi.Name), ifi.Name)
	}
	if len(conns) == 0 {
		if len(d.addrs) == 0 && len(hostAddresses()) == 0 {
			return ErrNoAddress
		}
		return errors.New("lantern: no interface to advertise on")
	}
	<-stop
	for _, c := range conns {
		// goodbye first (serve sends it as it returns), then close
		_ = c.SetReadDeadline(time.Now())
	}
	wg.Wait()
	for _, c := range conns {
		c.Close()
	}
	return nil
}

// advertisable reports whether a is an address to advertise: not a loopback, not a multicast or
// unspecified one. A link-local IPv6 address is (an IPv4 one, 169.254/16, is not: it is a failed
// DHCP).
func advertisable(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	return !a.Is4() || !a.IsLinkLocalUnicast()
}

// interfaceAddresses are the addresses to advertise on ifi.
func interfaceAddresses(ifi *net.Interface) []netip.Addr {
	var out []netip.Addr
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && advertisable(ip) {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

func hostAddresses() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && advertisable(ip) {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// Announcement is the unsolicited response a server sends when it starts, or its goodbye (every TTL
// 0) when it stops (RFC 6762 § 8.3, § 10.1): the multicast groups it is sent to are Serve's
// `announce` argument.
func (d *DNSSD) Announcement(goodbye bool) []byte { return d.announcement(goodbye) }
