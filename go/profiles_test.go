// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"fmt"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// versionCode is a platform's version_code from its own version, as Annex A reads it.
func versionCode(platform string, version json.RawMessage) (int64, error) {
	var text string
	var number float64
	isText := json.Unmarshal(version, &text) == nil
	if !isText {
		if err := json.Unmarshal(version, &number); err != nil {
			return 0, err
		}
		text = string(version)
	}
	switch platform {
	case "switch":
		return lantern.SwitchVersionCode(text)
	case "vita", "ps4":
		return lantern.AppVerCode(text)
	case "3ds":
		n := int64(number)
		_, err := lantern.N3DSVersionName(n)
		return n, err
	}
	if isText || number < 0 || number != float64(int64(number)) {
		return 0, fmt.Errorf("%s is not a version of %s", text, platform)
	}
	return int64(number), nil
}

func TestVersionCodeVectors(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Platform    string          `json:"platform"`
			Version     json.RawMessage `json:"version"`
			VersionCode int64           `json:"version_code"`
			VersionName *string         `json:"version_name"`
		} `json:"cases"`
		Refused []struct {
			Platform string          `json:"platform"`
			Version  json.RawMessage `json:"version"`
			Why      string          `json:"why"`
		} `json:"refused"`
	}
	testutil.Vectors(t, "version-codes", &vectors)
	if len(vectors.Cases) == 0 || len(vectors.Refused) == 0 {
		t.Fatal("the vectors are empty")
	}
	for _, c := range vectors.Cases {
		got, err := versionCode(c.Platform, c.Version)
		if err != nil || got != c.VersionCode {
			t.Errorf("%s %s: %d, %v; want %d", c.Platform, c.Version, got, err, c.VersionCode)
		}
		if c.Platform == "3ds" {
			name, err := lantern.N3DSVersionName(c.VersionCode)
			if err != nil || c.VersionName == nil || name != *c.VersionName {
				t.Errorf("3ds %d: %q, %v; want %v", c.VersionCode, name, err, c.VersionName)
			}
		}
	}
	for _, r := range vectors.Refused {
		if got, err := versionCode(r.Platform, r.Version); err == nil {
			t.Errorf("%s %s (%s): accepted as %d", r.Platform, r.Version, r.Why, got)
		}
	}
}
