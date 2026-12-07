// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// DiscoveryPort is the UDP port of LAN discovery (SPEC.md § 4.1).
const DiscoveryPort = 47115

// Discovery answers the datagram a client sends on UDP 47115 (SPEC.md § 4.1): only a datagram it can
// read, only to an address of a local network (L-4.1-2), a few times a second at most per address
// (L-4.1-3), with its handshake's uid, base and versions and the port it answers HTTPS on (L-4.1-1).
//
//	d := server.NewDiscovery(s, 443)
//	go d.ListenAndServe(":47115")
type Discovery struct {
	s         *Server
	httpsPort int
	mu        sync.Mutex
	hits      map[netip.Addr][]time.Time
	now       func() time.Time
}

// maxPerSecond is how many datagrams of one address are answered in a second.
const maxPerSecond = 5

// NewDiscovery is a responder for s, which answers HTTPS on httpsPort.
func NewDiscovery(s *Server, httpsPort int) *Discovery {
	return &Discovery{s: s, httpsPort: httpsPort, hits: map[netip.Addr][]time.Time{}, now: time.Now}
}

// isLocal reports whether ip is an address of a local network: loopback, private (RFC 1918, unique
// local), link-local, or shared (carrier-grade NAT, which no one routes to the internet).
func isLocal(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		(ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip))
}

func (d *Discovery) limited(ip netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	recent := d.hits[ip][:0]
	for _, t := range d.hits[ip] {
		if now.Sub(t) < time.Second {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxPerSecond {
		d.hits[ip] = recent
		return true
	}
	d.hits[ip] = append(recent, now)
	if len(d.hits) > 4096 { // keep the table small: forget the addresses that stopped
		for a, ts := range d.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Second {
				delete(d.hits, a)
			}
		}
	}
	return false
}

// Reply is the answer to one datagram from ip, or nil to stay silent.
func (d *Discovery) Reply(data []byte, ip netip.Addr) []byte {
	if len(data) > lantern.MaxDatagram || !isLocal(ip) {
		return nil
	}
	value, err := lantern.LoadJSON(data, lantern.LoadOptions{Limit: lantern.MaxDatagram, Where: "datagram"})
	if err != nil {
		return nil
	}
	doc, ok := value.(map[string]any)
	if !ok || doc["lantern"] != "discover" {
		return nil
	}
	if schema, err := lantern.SchemaOf(doc, "datagram"); err != nil || schema != lantern.Schema {
		return nil // not a request this server can read (SPEC.md § 3.2)
	}
	if d.limited(ip.Unmap()) {
		return nil
	}
	reply, err := lantern.Discovery{
		Schema: lantern.Schema, Lantern: "server", UID: d.s.uid, Name: d.s.name,
		Port: int64(d.httpsPort), Base: d.s.base, Versions: []int64{1},
	}.MarshalJSON()
	if err != nil || len(reply) > lantern.MaxDatagram {
		return nil
	}
	return reply
}

// Serve answers on conn until it is closed.
func (d *Discovery) Serve(conn net.PacketConn) error {
	buf := make([]byte, lantern.MaxDatagram+1)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var ip netip.Addr
		switch a := from.(type) {
		case *net.UDPAddr:
			ip, _ = netip.AddrFromSlice(a.IP)
		default:
			ap, err := netip.ParseAddrPort(from.String())
			if err != nil {
				continue
			}
			ip = ap.Addr()
		}
		if reply := d.Reply(buf[:n], ip); reply != nil {
			_, _ = conn.WriteTo(reply, from)
		}
	}
}

// ListenAndServe listens on the UDP address (":47115": DiscoveryPort on every interface) and
// answers until the process ends.
func (d *Discovery) ListenAndServe(address string) error {
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	return d.Serve(conn)
}
