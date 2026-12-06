// SPDX-License-Identifier: MIT

package fsx

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenPartRefusesASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(dir, "app.part")
	if err := os.Symlink(victim, part); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPart(part, 0o600, true); err == nil {
		f.Close()
		t.Fatal("a symlink in place of the .part was opened")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the file behind the symlink was changed: %q", b)
	}
}

func TestOpenPartRefusesANonRegularFile(t *testing.T) {
	dir := t.TempDir()
	part := filepath.Join(dir, "x.part")
	if err := os.Mkdir(part, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenPart(part, 0o600, true); err == nil {
		f.Close()
		t.Fatal("a directory was opened as a .part")
	}
}

func TestOpenPartMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	old := setUmask(0)
	defer setUmask(old)
	part := filepath.Join(t.TempDir(), "x.part")
	f, err := OpenPart(part, 0o600, true)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	st, _ := os.Stat(part)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
}

func TestOpenPartTruncates(t *testing.T) {
	part := filepath.Join(t.TempDir(), "x.part")
	os.WriteFile(part, []byte("0123456789"), 0o600)
	f, err := OpenPart(part, 0o600, true)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(part); st.Size() != 0 {
		t.Fatalf("size %d", st.Size())
	}
	os.WriteFile(part, []byte("0123456789"), 0o600)
	f, err = OpenPart(part, 0o600, false)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, _ := os.Stat(part); st.Size() != 10 {
		t.Fatalf("a resumed part was truncated: %d", st.Size())
	}
}

func TestCommit(t *testing.T) {
	dir := t.TempDir()
	part, dest := filepath.Join(dir, "a.part"), filepath.Join(dir, "a")
	f, err := OpenPart(part, 0o600, true)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("data")
	if err := Commit(f, part, dest); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "data" {
		t.Fatalf("%q", b)
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Fatal("the part is still there")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "sub", "f")
	if err := WriteFile(dest, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(dest, []byte("two"), 0o640); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "two" {
		t.Fatalf("%q", b)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "sub"))
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
}
