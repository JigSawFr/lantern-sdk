// SPDX-License-Identifier: MIT

// Command families prints, as JSON, the families the demo server offers (the handshake of a
// caller with no token, the only caller it has): what the SDK's table of families (README.md) is
// checked against (tools/check_matrix.py). Run it from go/.
package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"

	lantern "github.com/JigSawFr/lantern-sdk/go"
	"github.com/JigSawFr/lantern-sdk/go/internal/demo"
	"github.com/JigSawFr/lantern-sdk/go/server"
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
	s, err := server.New(lib, server.Options{UID: demo.UID, Name: "Demo shelf", Base: demo.Base})
	if err != nil {
		return err
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/lantern", nil))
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
