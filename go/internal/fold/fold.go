// SPDX-License-Identifier: MIT

// Package fold is the text comparison of SPEC.md § 2.3: Unicode's canonical caseless match (the
// Unicode Standard § 3.13, D145), which is NFD, default case folding, then NFD again, so that `É` and
// `é`, or `ß` and `ss`, are the same name.
//
// The standard library has neither normalisation nor full case folding, and the module keeps one
// dependency, so the tables are generated from Unicode's database (gen_tables.py). One thing is
// not done: the canonical reordering of combining marks (their combining class is not in the
// tables), so a name that stacks marks in an unusual order folds as it was written.
package fold

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	sBase  = 0xAC00
	lBase  = 0x1100
	vBase  = 0x1161
	tBase  = 0x11A7
	lCount = 19
	vCount = 21
	tCount = 28
	nCount = vCount * tCount
	sCount = lCount * nCount
)

// NFD is the canonical decomposition of s.
func NFD(s string) string {
	if isASCII(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		appendDecomposed(&b, r)
	}
	return b.String()
}

func appendDecomposed(b *strings.Builder, r rune) {
	switch {
	case r >= sBase && r < sBase+sCount:
		n := r - sBase
		b.WriteRune(lBase + n/nCount)
		b.WriteRune(vBase + (n%nCount)/tCount)
		if t := n % tCount; t != 0 {
			b.WriteRune(tBase + t)
		}
	case r < 0xC0:
		b.WriteRune(r)
	default:
		i := sort.Search(len(decompositions), func(i int) bool { return decompositions[i].r >= r })
		if i < len(decompositions) && decompositions[i].r == r {
			b.WriteString(decompositions[i].d)
			return
		}
		b.WriteRune(r)
	}
}

// Case is the default case folding of s (Unicode's CaseFolding.txt, status C and F).
func Case(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if f, ok := fullFolds[r]; ok {
			b.WriteString(f)
			continue
		}
		b.WriteRune(simple(r))
	}
	return b.String()
}

// simple is the same rune for every case of a letter: the lower case of the lowest rune of its fold
// orbit (K, k and the Kelvin sign are k), as the simple case folding gives.
func simple(r rune) rune {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}
	low := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < low {
			low = f
		}
	}
	return unicode.ToLower(low)
}

// Caseless is s as § 2.3 compares it: NFD, case folded, NFD again. Two names are the same when
// their Caseless forms are equal; a search term is in a name when its form is in the name's.
func Caseless(s string) string {
	if isASCII(s) {
		return strings.ToLower(s)
	}
	return NFD(Case(NFD(s)))
}

// Contains reports whether name holds term, compared as § 2.3 says.
func Contains(name, term string) bool {
	return strings.Contains(Caseless(name), Caseless(term))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
