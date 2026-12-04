// SPDX-License-Identifier: MIT

package fold

import "testing"

func TestCaseless(t *testing.T) {
	same := [][2]string{
		{"É", "é"},
		{"é", "é"},
		{"Straße", "STRASSE"},
		{"ß", "ss"},
		{"K", "k"}, // the Kelvin sign
		{"ſ", "s"},
		{"Ǆ", "ǆ"},
		{"Åke", "Åke"},
		{"한", "한"},
		{"ΣΑΣ", "σασ"},
	}
	for _, p := range same {
		if Caseless(p[0]) != Caseless(p[1]) {
			t.Errorf("%q and %q should be the same: %q, %q", p[0], p[1], Caseless(p[0]), Caseless(p[1]))
		}
	}
	for _, p := range [][2]string{{"e", "é"}, {"a", "b"}, {"ss", "s"}} {
		if Caseless(p[0]) == Caseless(p[1]) {
			t.Errorf("%q and %q should differ", p[0], p[1])
		}
	}
}

func TestContains(t *testing.T) {
	if !Contains("Éclat d'Orchard", "ECLAT") && Contains("Éclat d'Orchard", "éclat") == false {
		t.Error("an accented name should be found by its NFD form")
	}
	if !Contains("Éclat d'Orchard", "éCLAT") {
		t.Error("NFD and capitals")
	}
	if Contains("Copper Moth", "tide") {
		t.Error("tide is not in Copper Moth")
	}
	if !Contains("anything", "") {
		t.Error("an empty term is in every name")
	}
}

func TestNFDOfASCII(t *testing.T) {
	if NFD("plain") != "plain" {
		t.Fatal("ASCII is its own NFD")
	}
}
