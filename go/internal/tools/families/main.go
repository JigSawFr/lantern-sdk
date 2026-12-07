// SPDX-License-Identifier: MIT

// Command families prints, as JSON, the families the demo server offers (the handshake of its one
// device, with its token and its signature, as the conformance run calls): what the SDK's table of
// families (README.md) is checked against (tools/check_matrix.py). Run it from go/.
package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "families:", err)
		os.Exit(1)
	}
}

func run() error {
	lib, err := demo.Library()
	if err != nil {
		return err
	}
	accounts, creds, err := demo.Accounts()
	if err != nil {
		return err
	}
	opts := server.Options{UID: demo.UID, Name: "Demo shelf", Base: demo.Base, Accounts: accounts,
		Saves: server.NewMemorySaves(), EncryptedSaves: true, Requests: server.NewMemoryRequests()}
	demo.Serve(&opts, true)
	s, err := server.New(lib, opts)
	if err != nil {
		return err
	}
	req := httptest.NewRequest("GET", "/.well-known/lantern", nil)
	req.Header.Set("Authorization", "Bearer "+creds.Token)
	if err := lantern.SignRequest(creds.Key, req.Method, "http://"+req.Host+req.RequestURI, req.Header, nil, lantern.SignOptions{}); err != nil {
		return err
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	hello, err := lantern.Parse[lantern.Handshake](rec.Body.Bytes())
	if err != nil {
		return err
	}
	offered := []string{}
	for _, f := range lantern.Families {
		if hello.Features[f] > 0 {
			offered = append(offered, f)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"families": lantern.Families, "server": offered})
}
