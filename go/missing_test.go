// SPDX-License-Identifier: MIT

package lantern

import (
	"slices"
	"testing"
)

func app(id, title, appID, kind string, code int64, format string) App {
	return App{ID: id, Platform: "switch", TitleID: title, AppID: appID, Type: kind, VersionCode: code, Format: format}
}

func ids(apps []App) []string {
	var out []string
	for _, a := range apps {
		out = append(out, a.ID)
	}
	return out
}

func TestSwitchIDs(t *testing.T) {
	for id, want := range map[string][2]string{
		"0100AB1200010000": {"0100AB1200010000", "base"},
		"0100AB1200010800": {"0100AB1200010000", "update"},
		"0100AB1200011001": {"0100AB1200010000", "dlc"},
	} {
		title, kind, err := SwitchIDs(id)
		if err != nil || title != want[0] || kind != want[1] {
			t.Errorf("%s: %s %s %v", id, title, kind, err)
		}
	}
	if _, _, err := SwitchIDs("0100ab1200010000"); err == nil {
		t.Error("lower case is not a Switch id")
	}
}

func TestMissing(t *testing.T) {
	const game, upd, dlc = "0100AB1200010000", "0100AB1200010800", "0100AB1200011001"
	apps := []App{
		app("a1", game, game, "base", 0, "nsp"),
		app("a2", game, upd, "update", 65536, "nsz"),
		app("a3", game, upd, "update", 131072, "nsz"),
		app("a4", game, dlc, "dlc", 0, "nsp"),
		app("a5", "0100CD3400020000", "0100CD3400020000", "base", 0, "xci"),
		{ID: "x1", Platform: "android", TitleID: "org.example", AppID: "org.example", Type: "base"},
	}
	cases := []struct {
		name      string
		installed []InstalledApp
		want      []string
		formats   []string
		satisfies []string
		got       []string
	}{
		{"base only", nil, []string{"base"}, nil, nil, []string{"a1", "a5"}},
		{"newest update", []InstalledApp{{AppID: game}}, []string{"update"}, nil, nil, []string{"a3"}},
		{"update done", []InstalledApp{{AppID: game}, {AppID: upd, VersionCode: 131072}}, []string{"update", "dlc"}, nil, nil, []string{"a4"}},
		{"a version twice counts by its highest", []InstalledApp{{AppID: upd, VersionCode: 1}, {AppID: game}, {AppID: upd, VersionCode: 131072}}, []string{"update"}, nil, nil, nil},
		{"unknown id ignored", []InstalledApp{{AppID: "0100FFFF00000000"}}, []string{"update", "dlc"}, nil, nil, nil},
		{"unknown switch update gives its game", []InstalledApp{{AppID: "0100AB1200010800", VersionCode: 0}}, []string{"update"}, nil, nil, []string{"a2", "a3"}[1:]},
		{"formats", nil, []string{"base"}, []string{"xci"}, nil, []string{"a5"}},
		{"empty formats leave nothing", nil, []string{"base"}, []string{}, nil, nil},
	}
	for _, c := range cases {
		got := ids(Missing(apps, "switch", c.installed, c.want, c.formats, c.satisfies))
		if !slices.Equal(got, c.got) {
			t.Errorf("%s: %v, expected %v", c.name, got, c.got)
		}
	}
}

func TestMissingIncludes(t *testing.T) {
	merged := app("m", "0100AB1200010000", "0100AB1200010000", "base", 131072, "nsp")
	merged.Includes = []AppIncludes{{AppID: "0100AB1200010800", VersionCode: 131072}}
	apps := []App{merged, app("u", "0100AB1200010000", "0100AB1200010800", "update", 131072, "nsp")}
	got := Missing(apps, "switch", []InstalledApp{{AppID: "0100AB1200010000", VersionCode: 131072}}, []string{"update"}, nil, nil)
	if len(got) != 0 {
		t.Errorf("the update the base includes is not offered: %v", ids(got))
	}
}

func TestMissingRequires(t *testing.T) {
	a := app("r", "0100CD3400020000", "0100CD3400020000", "base", 0, "nsz")
	a.Requires = []string{"fs-compression"}
	if got := Missing([]App{a}, "switch", nil, []string{"base"}, nil, []string{}); len(got) != 0 {
		t.Error("an app that requires something is left out when nothing is satisfied")
	}
	if got := Missing([]App{a}, "switch", nil, []string{"base"}, nil, []string{"fs-compression"}); len(got) != 1 {
		t.Error("satisfied")
	}
}
