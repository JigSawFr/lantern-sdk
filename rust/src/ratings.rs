//! Rating caps (SPEC.md § 5.6): the age a rating is read as, the age of a
//! title or a homebrew for a cap, and whether a cap hides it. A server hides
//! what is above a token's cap everywhere; a client shows the cap its token
//! carries (the handshake's `account.rating_cap`). Test vectors:
//! `vectors/rating-caps.json`.

use crate::generated::models::{Rating, RatingCap};

/// The age each rating of each system is read as (SPEC.md § 5.6).
pub const RATING_AGES: &[(&str, &[(&str, i64)])] = &[
    (
        "PEGI",
        &[("3", 3), ("7", 7), ("12", 12), ("16", 16), ("18", 18)],
    ),
    (
        "ESRB",
        &[
            ("EC", 3),
            ("E", 6),
            ("E10+", 10),
            ("T", 13),
            ("M", 17),
            ("AO", 18),
        ],
    ),
    (
        "CERO",
        &[("A", 0), ("B", 12), ("C", 15), ("D", 17), ("Z", 18)],
    ),
    (
        "USK",
        &[("0", 0), ("6", 6), ("12", 12), ("16", 16), ("18", 18)],
    ),
    (
        "ACB",
        &[
            ("G", 0),
            ("PG", 8),
            ("M", 15),
            ("MA15+", 15),
            ("R18+", 18),
            ("X18+", 18),
        ],
    ),
    (
        "CLASSIND",
        &[
            ("L", 0),
            ("10", 10),
            ("12", 12),
            ("14", 14),
            ("16", 16),
            ("18", 18),
        ],
    ),
    ("GRAC", &[("ALL", 0), ("12", 12), ("15", 15), ("18", 18)]),
];

/// The age of one rating; `None` for a system or a rating the table does not list.
#[must_use]
pub fn rating_age(system: &str, rating: &str) -> Option<i64> {
    RATING_AGES
        .iter()
        .find(|(name, _)| *name == system)?
        .1
        .iter()
        .find(|(name, _)| *name == rating)
        .map(|(_, age)| *age)
}

/// The age a cap allows: its `age`, or its rating's; `None` when the table
/// cannot read it.
#[must_use]
pub fn cap_age(cap: &RatingCap) -> Option<i64> {
    match (&cap.age, &cap.system, &cap.rating) {
        (Some(age), _, _) => Some(*age),
        (None, Some(system), Some(rating)) => rating_age(system, rating),
        _ => None,
    }
}

fn hides_unrated(cap: &RatingCap) -> bool {
    cap.unrated.as_deref() == Some("hide")
}

/// The one cap that holds both `a` and `b` (a token's and its account's): the
/// lower age, and `hide` for the unrated when either hides them. A cap the
/// table cannot read hides everything rated (see [`hidden_by_cap`]), so it is
/// the stricter; between equal ages `a` stays. `None` is no cap.
#[must_use]
pub fn stricter_cap(a: Option<RatingCap>, b: Option<RatingCap>) -> Option<RatingCap> {
    let (a, b) = match (a, b) {
        (None, other) | (other, None) => return other,
        (Some(a), Some(b)) => (a, b),
    };
    let hide = hides_unrated(&a) || hides_unrated(&b);
    let (age_a, age_b) = (cap_age(&a), cap_age(&b));
    let mut chosen = if age_a.is_none() || age_b.is_some_and(|b| age_a.is_some_and(|a| a <= b)) {
        a
    } else {
        b
    };
    if hide && !hides_unrated(&chosen) {
        chosen.unrated = Some("hide".to_owned());
    }
    Some(chosen)
}

/// The age of what has `ratings`, for `cap`: its rating of the cap's system
/// when it has one the table reads, otherwise the highest age of its ratings
/// the table reads; `None` when it is unrated.
#[must_use]
pub fn age_of(ratings: &[Rating], cap: Option<&RatingCap>) -> Option<i64> {
    let highest = |only: Option<&str>| {
        ratings
            .iter()
            .filter(|r| only.is_none_or(|system| r.system == system))
            .filter_map(|r| rating_age(&r.system, &r.rating))
            .max()
    };
    cap.and_then(|c| c.system.as_deref())
        .and_then(|system| highest(Some(system)))
        .or_else(|| highest(None))
}

/// Whether a token of `cap` must not see what has `ratings` (SPEC.md § 5.6):
/// above the cap's age, or unrated with `unrated` `hide`. A cap the table
/// cannot read hides everything rated, so that it never loosens.
#[must_use]
pub fn hidden_by_cap(ratings: &[Rating], cap: Option<&RatingCap>) -> bool {
    let Some(cap) = cap else {
        return false;
    };
    match age_of(ratings, Some(cap)) {
        None => hides_unrated(cap),
        Some(age) => cap_age(cap).is_none_or(|limit| age > limit),
    }
}

/// Why `cap` is not a rating cap (SPEC.md § 5.6); `None` when it is one.
#[must_use]
pub fn cap_problem(cap: &RatingCap) -> Option<&'static str> {
    if !cap.extra.is_empty() {
        return Some("a rating cap is {age} or {system, rating}, and unrated");
    }
    if cap
        .unrated
        .as_deref()
        .is_some_and(|u| u != "show" && u != "hide")
    {
        return Some("unrated is show or hide");
    }
    match (&cap.age, &cap.system, &cap.rating) {
        (Some(age), None, None) if (0..=99).contains(age) => None,
        (Some(_), _, _) => Some("a rating cap's age is 0 to 99, alone"),
        (None, Some(system), Some(rating)) if rating_age(system, rating).is_some() => None,
        (None, Some(_), Some(_)) => Some("a rating cap's rating is one of its system's table"),
        _ => Some("a rating cap is an age, or a system and its rating"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(
        age: Option<i64>,
        system: Option<&str>,
        rating: Option<&str>,
        unrated: Option<&str>,
    ) -> RatingCap {
        RatingCap {
            age,
            system: system.map(str::to_owned),
            rating: rating.map(str::to_owned),
            unrated: unrated.map(str::to_owned),
            ..RatingCap::default()
        }
    }

    #[test]
    fn the_stricter_of_two_caps() {
        let twelve = cap(Some(12), None, None, None);
        let sixteen_hide = cap(Some(16), None, None, Some("hide"));
        let both = stricter_cap(Some(twelve.clone()), Some(sixteen_hide)).unwrap_or_default();
        assert_eq!(
            (both.age, both.unrated.as_deref()),
            (Some(12), Some("hide"))
        );
        assert_eq!(stricter_cap(None, Some(twelve.clone())), Some(twelve));
        assert_eq!(stricter_cap(None, None), None);
    }

    #[test]
    fn what_a_cap_is() {
        assert_eq!(cap_problem(&cap(Some(12), None, None, None)), None);
        assert_eq!(
            cap_problem(&cap(None, Some("PEGI"), Some("12"), Some("hide"))),
            None
        );
        assert!(cap_problem(&cap(Some(100), None, None, None)).is_some());
        assert!(cap_problem(&cap(Some(12), Some("PEGI"), None, None)).is_some());
        assert!(cap_problem(&cap(None, Some("PEGI"), Some("RP"), None)).is_some());
        assert!(cap_problem(&cap(Some(12), None, None, Some("maybe"))).is_some());
        assert!(cap_problem(&RatingCap::default()).is_some());
    }
}
