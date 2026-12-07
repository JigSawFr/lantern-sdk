// SPDX-License-Identifier: MIT

package lantern_test

import (
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

func TestRatingCapVectors(t *testing.T) {
	var vectors struct {
		Ages  map[string]map[string]int64 `json:"ages"`
		Cases []struct {
			Name    string            `json:"name"`
			Ratings []lantern.Rating  `json:"ratings"`
			Cap     lantern.RatingCap `json:"cap"`
			Age     *int64            `json:"age"`
			Hidden  bool              `json:"hidden"`
		} `json:"cases"`
	}
	testutil.Vectors(t, "rating-caps", &vectors)
	for system, table := range vectors.Ages {
		for rating, want := range table {
			if got, ok := lantern.RatingAge(system, rating); !ok || got != want {
				t.Errorf("%s %s: %d, %v, want %d", system, rating, got, ok, want)
			}
		}
	}
	for _, c := range vectors.Cases {
		age, ok := lantern.AgeOf(c.Ratings, &c.Cap)
		if ok != (c.Age != nil) || (ok && age != *c.Age) {
			t.Errorf("%s: age %d, %v; want %v", c.Name, age, ok, c.Age)
		}
		if got := lantern.HiddenByCap(c.Ratings, &c.Cap); got != c.Hidden {
			t.Errorf("%s: hidden %v, want %v", c.Name, got, c.Hidden)
		}
	}
}

func TestNoCapHidesNothing(t *testing.T) {
	if lantern.HiddenByCap([]lantern.Rating{{System: "PEGI", Rating: "18"}}, nil) {
		t.Error("no cap hides nothing")
	}
}

func TestStricterCap(t *testing.T) {
	age := func(n int64) *lantern.RatingCap { return &lantern.RatingCap{Age: &n} }
	hide := "hide"
	if got := lantern.StricterCap(age(12), age(7)); *got.Age != 7 {
		t.Errorf("the lower age holds: %d", *got.Age)
	}
	if got := lantern.StricterCap(age(7), nil); *got.Age != 7 {
		t.Error("no cap on one side: the other")
	}
	if lantern.StricterCap(nil, nil) != nil {
		t.Error("no cap at all")
	}
	hidden := &lantern.RatingCap{Age: func() *int64 { n := int64(16); return &n }(), Unrated: &hide}
	got := lantern.StricterCap(age(7), hidden)
	if *got.Age != 7 || got.Unrated == nil || *got.Unrated != "hide" {
		t.Errorf("hide for the unrated when either hides: %+v", got)
	}
	if age(7).Unrated != nil {
		t.Error("the input is not changed")
	}
	unreadable := &lantern.RatingCap{System: func() *string { s := "OFLC"; return &s }(), Rating: func() *string { s := "M"; return &s }()}
	if got := lantern.StricterCap(age(12), unreadable); got != unreadable {
		t.Error("a cap the table cannot read is the stricter")
	}
}
