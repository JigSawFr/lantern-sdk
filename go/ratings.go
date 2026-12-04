// SPDX-License-Identifier: MIT

package lantern

// Rating caps (SPEC.md § 5.6): the age a rating is read as, the age of a title or a homebrew for a cap,
// and whether a cap hides it. A server hides what is above a token's cap everywhere; a client shows the
// cap its token carries (the handshake's `account.rating_cap`). Test vectors: `vectors/rating-caps.json`.

// RatingAges are the age each rating of each system is read as (SPEC.md § 5.6).
var RatingAges = map[string]map[string]int64{
	"PEGI":     {"3": 3, "7": 7, "12": 12, "16": 16, "18": 18},
	"ESRB":     {"EC": 3, "E": 6, "E10+": 10, "T": 13, "M": 17, "AO": 18},
	"CERO":     {"A": 0, "B": 12, "C": 15, "D": 17, "Z": 18},
	"USK":      {"0": 0, "6": 6, "12": 12, "16": 16, "18": 18},
	"ACB":      {"G": 0, "PG": 8, "M": 15, "MA15+": 15, "R18+": 18, "X18+": 18},
	"CLASSIND": {"L": 0, "10": 10, "12": 12, "14": 14, "16": 16, "18": 18},
	"GRAC":     {"ALL": 0, "12": 12, "15": 15, "18": 18},
}

// RatingAge is the age of one rating; ok is false for a system or a rating the table does not list.
func RatingAge(system, rating string) (age int64, ok bool) {
	age, ok = RatingAges[system][rating]
	return age, ok
}

// CapAge is the age a cap allows: its `age`, or its rating's; ok is false when the table cannot read it.
func CapAge(cap *RatingCap) (age int64, ok bool) {
	if cap == nil {
		return 0, false
	}
	if cap.Age != nil {
		return *cap.Age, true
	}
	if cap.System != nil && cap.Rating != nil {
		return RatingAge(*cap.System, *cap.Rating)
	}
	return 0, false
}

func hides(cap *RatingCap) bool { return cap != nil && cap.Unrated != nil && *cap.Unrated == "hide" }

// StricterCap is the one cap that holds both a and b (a token's and its account's): the lower age, and
// `hide` for the unrated when either hides them. A cap the table cannot read hides everything rated (see
// HiddenByCap), so it is the stricter; between equal ages a stays. nil is no cap.
func StricterCap(a, b *RatingCap) *RatingCap {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	ageA, okA := CapAge(a)
	ageB, okB := CapAge(b)
	chosen := b
	if !okA || (okB && ageA <= ageB) {
		chosen = a
	}
	if (hides(a) || hides(b)) && !hides(chosen) {
		copied := *chosen
		hide := "hide"
		copied.Unrated = &hide
		chosen = &copied
	}
	return chosen
}

// AgeOf is the age of a title (or a homebrew) of ratings, for cap: its rating of the cap's system when it
// has one the table reads, otherwise the highest age of its ratings the table reads; ok is false when it
// is unrated.
func AgeOf(ratings []Rating, cap *RatingCap) (age int64, ok bool) {
	if cap != nil && cap.System != nil {
		for _, r := range ratings {
			if r.System != *cap.System {
				continue
			}
			if a, known := RatingAge(r.System, r.Rating); known && (!ok || a > age) {
				age, ok = a, true
			}
		}
		if ok {
			return age, true
		}
	}
	for _, r := range ratings {
		if a, known := RatingAge(r.System, r.Rating); known && (!ok || a > age) {
			age, ok = a, true
		}
	}
	return age, ok
}

// HiddenByCap says whether a token of cap must not see what has ratings (SPEC.md § 5.6): above the cap's
// age, or unrated with `unrated` `hide`. A cap the table cannot read hides everything rated, so that it
// never loosens.
func HiddenByCap(ratings []Rating, cap *RatingCap) bool {
	if cap == nil {
		return false
	}
	age, ok := AgeOf(ratings, cap)
	if !ok {
		return hides(cap)
	}
	limit, readable := CapAge(cap)
	return !readable || age > limit
}
