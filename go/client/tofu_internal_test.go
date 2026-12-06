// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type tlsTripper func(*http.Request) *http.Response

func (f tlsTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := f(r)
	resp.Request = r
	return resp, nil
}

// The key a pairing pins is the key of the connection that carried the pairing's answer, not the key
// the last connection of the client happened to show: two requests at once must not swap them.
func TestResponseCarriesItsOwnKey(t *testing.T) {
	a, b := testCert(t), testCert(t)
	var c *Client
	rt := tlsTripper(func(r *http.Request) *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")),
			TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{a}}}
	})
	c, err := New("https://example.org", Options{HTTPClient: &http.Client{Transport: rt}, TrustOnFirstUse: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.send(context.Background(), &call{method: http.MethodGet, path: "/x", wellKnown: true, what: "test"}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if resp.spki != spki(a) {
		t.Fatalf("the response says %s, its connection showed %s", resp.spki, spki(a))
	}
	// another request of the client ends on a connection with another key, afterwards
	c.checkPin(&http.Response{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{b}}})
	if c.LastSPKI() == resp.spki {
		t.Fatal("setup: the last key is the response's")
	}
}
