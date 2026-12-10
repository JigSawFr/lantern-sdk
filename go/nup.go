// SPDX-License-Identifier: MIT

package lantern

import (
	"fmt"
	"regexp"
	"strings"
)

// NupPart is the most bytes a file holds on FAT32: 4 GiB - 1 (SPEC.md Annex A.1, L-A.1-4).
const NupPart int64 = 4294967295

// nupForbidden is what a file system forbids in a name (L-A.1-2): / \ : " * ? < > | and control characters.
var nupForbidden = regexp.MustCompile(`[/\\:"*?<>|\x00-\x1f\x7f]`)

// NupFile is a file a client writes for a nup: its path on the card and its size.
type NupFile struct {
	Path string
	Size int64
}

// NupFiles says where a client writes a nup and in which parts (SPEC.md Annex A.1): one file
// /Games/<name> [<app_id>][v<version_code>].nup, or on FAT32 (fat32) a file over NupPart bytes in parts of at
// most that many bytes, ….nup.001, ….nup.002 and so on, in order (L-A.1-2, L-A.1-4). <name> is title without
// the characters the file systems forbid, the spaces and dots at its ends trimmed, and cut so that every name
// stays under 255 bytes ("game" when nothing is left). The file is written as <path>.part first and renamed
// once its SHA-256 is checked (L-A.1-3, not in this list).
func NupFiles(title, appID string, versionCode, size int64, fat32 bool) []NupFile {
	suffix := fmt.Sprintf(" [%s][v%d].nup", appID, versionCode)
	budget := 255 - len(suffix)
	if fat32 && size > NupPart {
		budget -= 4
	}
	name := []rune(strings.Trim(nupForbidden.ReplaceAllString(title, ""), " ."))
	for len(name) > 0 && len(string(name)) > budget {
		name = name[:len(name)-1]
	}
	clean := strings.TrimRight(string(name), " .")
	if clean == "" {
		clean = "game"
	}
	base := "/Games/" + clean + suffix
	if !fat32 || size <= NupPart {
		return []NupFile{{base, size}}
	}
	var parts []NupFile
	for left, n := size, 1; left > 0; left, n = left-NupPart, n+1 {
		parts = append(parts, NupFile{fmt.Sprintf("%s.%03d", base, n), min(left, NupPart)})
	}
	return parts
}
