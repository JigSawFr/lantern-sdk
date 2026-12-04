// SPDX-License-Identifier: MIT

package lantern

import (
	"fmt"
	"regexp"
	"strconv"
)

var switchAppID = regexp.MustCompile(`^[0-9A-F]{16}$`)

// SwitchIDs are the title id and the type of a Nintendo Switch app id (Annex A.1): a base's id ends
// in 000 (its lowest 13 bits zero), its update's in 800, an add-on's otherwise.
func SwitchIDs(appID string) (titleID, kind string, err error) {
	if !switchAppID.MatchString(appID) {
		return "", "", fmt.Errorf("%q is not a Switch id", appID)
	}
	n, err := strconv.ParseUint(appID, 16, 64)
	if err != nil {
		return "", "", err
	}
	switch n & 0x1FFF {
	case 0:
		kind = "base"
	case 0x800:
		kind = "update"
	default:
		kind = "dlc"
	}
	return fmt.Sprintf("%016X", n&^0x1FFF), kind, nil
}

// Missing is what a device of platform is missing (SPEC.md § 6.3), among apps (those of other
// platforms are left out): for each installed game its newest update above the highest version
// installed (with "update" in want), the add-ons it lacks ("dlc"), the games it lacks ("base"). An
// installed app that is one of apps also installs what it includes (L-6.3-4). An app id listed twice
// counts by its highest version code, and one the library does not know is ignored.
//
// formats and satisfies, when not nil, are applied last and leave out the apps the device cannot
// install (L-6.3-3): nil is no filter, an empty list leaves out every app (every app has a format).
// The result keeps the order of apps.
func Missing(apps []App, platform string, installed []InstalledApp, want, formats, satisfies []string) []App {
	var mine []App
	for _, a := range apps {
		if a.Platform == platform {
			mine = append(mine, a)
		}
	}
	type version struct {
		appID string
		code  int64
	}
	have := make([]version, 0, len(installed))
	for _, i := range installed {
		have = append(have, version{i.AppID, i.VersionCode})
	}
	for _, i := range installed {
		for _, a := range mine {
			if a.AppID == i.AppID && a.VersionCode == i.VersionCode {
				for _, inc := range a.Includes {
					have = append(have, version{inc.AppID, inc.VersionCode})
				}
			}
		}
	}
	replaces := false
	if p := ProfileOf(platform); p != nil {
		replaces = p.NewerBaseReplaces
	}
	byApp := map[string]App{}
	for _, a := range mine {
		if _, ok := byApp[a.AppID]; !ok {
			byApp[a.AppID] = a
		}
	}
	highest := map[string]int64{} // a game's (title id) highest installed base or update
	ids := map[string]bool{}
	for _, v := range have {
		ids[v.appID] = true
		var title, kind string
		if known, ok := byApp[v.appID]; ok {
			title, kind = known.TitleID, known.Type
		} else if t, k, err := SwitchIDs(v.appID); platform == "switch" && err == nil {
			title, kind = t, k
		} else {
			continue // a game this server does not know
		}
		if kind == "base" || kind == "update" {
			if cur, ok := highest[title]; !ok || v.code > cur {
				highest[title] = v.code
			}
		}
	}
	wants := map[string]bool{}
	for _, w := range want {
		wants[w] = true
	}
	chosen := map[string]bool{} // by app id (of the listing)
	for title, code := range highest {
		var updates []App
		var newest int64 = -1
		for _, a := range mine {
			if a.TitleID != title {
				continue
			}
			isUpdate := a.Type == "update"
			if replaces {
				isUpdate = a.Type == "base" && ids[a.AppID]
			}
			if isUpdate {
				updates = append(updates, a)
				newest = max(newest, a.VersionCode)
			}
		}
		if wants["update"] && newest > code {
			for _, a := range updates {
				if a.VersionCode == newest {
					chosen[a.ID] = true
				}
			}
		}
		if wants["dlc"] {
			for _, a := range mine {
				if a.TitleID == title && a.Type == "dlc" && !ids[a.AppID] {
					chosen[a.ID] = true
				}
			}
		}
	}
	if wants["base"] {
		for _, a := range mine {
			if _, known := highest[a.TitleID]; a.Type == "base" && !known {
				chosen[a.ID] = true
			}
		}
	}
	var out []App
	for _, a := range mine {
		if !chosen[a.ID] || !installable(a, formats, satisfies) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func installable(a App, formats, satisfies []string) bool {
	if formats != nil && !hasWord(formats, a.Format) {
		return false
	}
	if satisfies != nil {
		for _, token := range a.Requires {
			if !hasWord(satisfies, token) {
				return false
			}
		}
	}
	return true
}

func hasWord(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
