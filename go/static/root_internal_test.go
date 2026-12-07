// SPDX-License-Identifier: MIT

package static

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A file is read through the folder's root, never by a path that a link planted since the check can lead
// elsewhere (audit B14).
func TestFileInRootDoesNotFollowALinkOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are POSIX")
	}
	outside := filepath.Join(t.TempDir(), "secret.bin")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "ok.bin"), []byte("fine"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, err := fileInRoot(root, folder, "ok.bin")
	if err != nil || f.Size != 4 {
		t.Fatalf("a file of the folder: %v, %+v", err, f)
	}
	// Replaced by a link out after it was checked: neither its hash nor its later opening follow it.
	if err := os.Remove(filepath.Join(folder, "ok.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(folder, "ok.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := fileInRoot(root, folder, "ok.bin"); err == nil {
		t.Fatal("a link out of the folder was hashed")
	}
	if rc, err := f.Open(); err == nil {
		data, _ := io.ReadAll(rc)
		rc.Close()
		t.Fatalf("a link out of the folder was opened: %q", data)
	}
	if _, err := readInRoot(root, "ok.bin"); err == nil {
		t.Fatal("a link out of the folder was read")
	}
}
