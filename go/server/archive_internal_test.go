// SPDX-License-Identifier: MIT

package server

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// An archive whose entries inflate far beyond their size is refused, not read into memory.
func TestMakePackageRefusesAnArchiveThatInflatesTooFar(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 4<<20)); err != nil { // 4 MiB of zeros: a few kilobytes packed
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	old := maxArchiveExpanded
	maxArchiveExpanded = 1 << 20
	defer func() { maxArchiveExpanded = old }()
	_, _, err = MakePackage(buf.Bytes(), "zip", "switch", "org.example.big", "", nil)
	if err == nil || !strings.Contains(err.Error(), "inflates") {
		t.Fatalf("%v", err)
	}
	maxArchiveExpanded = 8 << 20
	p, _, err := MakePackage(buf.Bytes(), "zip", "switch", "org.example.big", "", nil)
	if err != nil || len(p.Manifest) != 1 || p.Manifest[0].Size != 4<<20 {
		t.Fatalf("%v %+v", err, p.Manifest)
	}
}
