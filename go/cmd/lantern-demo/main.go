// SPDX-License-Identifier: MIT

// Command lantern-demo serves a small fictional library (internal/demo) with the Go server, for the
// conformance suite and for trying a client:
//
//	go run ./cmd/lantern-demo -addr 127.0.0.1:8090
//	python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2); on any other address it needs a
// certificate and a key (-cert, -key), TLS 1.2 or later.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/internal/demo"
	"github.com/JigSawFr/lantern-sdk/go/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "the address to serve on")
	cert := flag.String("cert", "", "a certificate (PEM): serve TLS")
	key := flag.String("key", "", "its key (PEM)")
	discovery := flag.String("discovery", "", "a UDP address to answer LAN discovery on (:47115)")
	dnssd := flag.String("dnssd", "", "a UDP address to answer DNS-SD queries on, unicast (127.0.0.1:5353); without it, no DNS-SD")
	multicast := flag.Bool("mdns", false, "advertise with DNS-SD over multicast DNS on the host's interfaces")
	flag.Parse()
	if err := run(*addr, *cert, *key, *discovery, *dnssd, *multicast); err != nil {
		fmt.Fprintln(os.Stderr, "lantern-demo:", err)
		os.Exit(1)
	}
}

func run(addr, cert, key, discovery, dnssd string, multicast bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	tlsOn := cert != "" || key != ""
	if !tlsOn && !lantern.IsLoopback(host) {
		return fmt.Errorf("plain HTTP is for a loopback address only (SPEC.md § 2): give -cert and -key for %s", addr)
	}
	lib, err := demo.Library()
	if err != nil {
		return err
	}
	s, err := server.New(lib, server.Options{
		UID: demo.UID, Name: "Demo shelf", Base: demo.Base,
		SoftwareName: "lantern-demo-go", SoftwareVersion: lantern.Version,
		Motd:        "A fictional library, for tests.",
		CORSOrigins: []string{demo.Origin},
		OnError:     func(r *http.Request, err error) { log.Printf("%s %s: %v", r.Method, r.URL.Path, err) },
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	for _, p := range s.Patterns() {
		mux.Handle(p, s)
	}
	if discovery != "" {
		httpsPort, _ := strconv.Atoi(port)
		go func() { log.Println(server.NewDiscovery(s, httpsPort).ListenAndServe(discovery)) }()
	}
	if dnssd != "" || multicast {
		httpsPort, _ := strconv.Atoi(port)
		ad := server.NewDNSSD(s, httpsPort, "", netip.MustParseAddr("127.0.0.1"))
		if dnssd != "" {
			conn, err := net.ListenPacket("udp", dnssd)
			if err != nil {
				return err
			}
			go func() { log.Println(ad.Serve(conn, nil)) }()
		}
		if multicast {
			ad = server.NewDNSSD(s, httpsPort, "")
			go func() { log.Println(ad.ListenAndServe(make(chan struct{}))) }()
		}
	}
	srv := &http.Server{Addr: addr, Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Printf("serving %s on %s", demo.Base, addr)
	if tlsOn {
		return srv.ListenAndServeTLS(cert, key)
	}
	return srv.ListenAndServe()
}
