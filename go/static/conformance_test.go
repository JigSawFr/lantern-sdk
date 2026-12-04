// SPDX-License-Identifier: MIT

package static_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/JigSawFr/lantern-sdk/go/internal/demo"
	"github.com/JigSawFr/lantern-sdk/go/internal/testutil"
	"github.com/JigSawFr/lantern-sdk/go/static"
)

// staticLevel is the conformance level a static library the generator wrote reaches (SPEC.md § 17):
// (tools/site_data.py reads Go's server levels from server/conformance_test.go, not from here).
const staticLevel = "Lantern Static"

// The specification's conformance suite (spec/conformance/run.py --static) over what Export writes from
// the demo library: the whole of it passes, and the level reached is staticLevel. It needs a Python with
// `jsonschema` and `referencing` (spec/tools/requirements.txt): LANTERN_PYTHON names it, and the test is
// skipped without it.
func TestConformanceStatic(t *testing.T) {
	python := os.Getenv("LANTERN_PYTHON")
	if python == "" {
		t.Skip("LANTERN_PYTHON is not set: no conformance suite to run")
	}
	suite := filepath.Join(testutil.SpecDir(t), "conformance", "run.py")
	src, err := demo.StaticSource(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := static.Export(out, src, static.ExportOptions{UID: demo.UID, Name: "Demo shelf", Generated: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	// The same files as a folder, and over HTTP (a web host, with the header a page of any origin needs).
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		http.FileServer(http.Dir(out)).ServeHTTP(w, r)
	}))
	defer web.Close()
	for name, target := range map[string]string{"folder": out, "http": web.URL + "/"} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(python, suite, "--static", target)
			var report bytes.Buffer
			cmd.Stdout, cmd.Stderr = &report, &report
			if err := cmd.Run(); err != nil {
				t.Fatalf("the suite: %v\n%s", err, tail(report.String(), 60))
			}
			t.Log("\n" + tail(report.String(), 20))
			if m := regexp.MustCompile(`(\d+) passed, (\d+) failed`).FindStringSubmatch(report.String()); m == nil || m[2] != "0" {
				t.Fatalf("the suite's count: %v", m)
			}
			if m := regexp.MustCompile(`(?m)^Levels reached \([^)]*\): (.*)$`).FindStringSubmatch(report.String()); m == nil || m[1] != staticLevel {
				t.Errorf("the levels reached are not %q:\n%s", staticLevel, tail(report.String(), 14))
			}
			for _, line := range strings.Split(report.String(), "\n") {
				// the CORS check reads an address: a folder has none to answer
				if strings.HasPrefix(line, "SKIP") && strings.Contains(line, "static.") && !(name == "folder" && strings.Contains(line, "static.cors")) {
					t.Errorf("a static check was skipped: %s", line)
				}
			}
		})
	}
}

func tail(s string, lines int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}
