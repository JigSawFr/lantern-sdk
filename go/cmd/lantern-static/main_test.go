// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/static"
)

func TestCommand(t *testing.T) {
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "site")
	os.WriteFile(filepath.Join(dir, "frostline.nsz"), []byte("fictional bytes"), 0o644)
	meta := `{"schema":1,"name":"Lea's library","apps":[{"path":"frostline.nsz","platform":"switch","title_id":"0100ABCD00010000","app_id":"0100ABCD00010000","type":"base","name":"Frostline Tales","format":"nsz"}]}`
	os.WriteFile(filepath.Join(dir, static.MetadataFile), []byte(meta), 0o644)

	var stderr bytes.Buffer
	if code := run([]string{dir, "--out", out, "--page-size", "50"}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "written to "+out) {
		t.Errorf("said: %q", stderr.String())
	}
	lib, err := static.Open(out, static.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer lib.Close()
	hello, err := lib.Handshake(context.Background())
	if err != nil || hello.Name != "Lea's library" || hello.Static.PageSize != 50 || !lantern.IsValidUID(hello.UID) {
		t.Fatalf("the handshake: %+v, %v", hello, err)
	}
	// run again: the uid never changes
	if code := run([]string{"--out", out, dir}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	again, _ := lib.Handshake(context.Background())
	if again.UID != hello.UID {
		t.Errorf("the uid changed: %s, then %s", hello.UID, again.UID)
	}
}

func TestCommandRefuses(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no arguments":     {},
		"no output":        {dir},
		"two folders":      {dir, dir, "--out", t.TempDir()},
		"no metadata file": {dir, "--out", t.TempDir()},
		"an unknown flag":  {dir, "--out", t.TempDir(), "--nothing"},
		"a page of 5000":   {dir, "--out", t.TempDir(), "--page-size", "5000"},
	} {
		var stderr bytes.Buffer
		if code := run(args, &stderr); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	// a metadata file of a newer schema writes nothing
	out := t.TempDir()
	os.WriteFile(filepath.Join(dir, static.MetadataFile), []byte(`{"schema":2}`), 0o644)
	var stderr bytes.Buffer
	if code := run([]string{dir, "--out", out}, &stderr); code != 2 {
		t.Errorf("a newer schema: exit %d", code)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Error("something was written")
	}
}
