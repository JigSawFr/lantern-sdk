// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Rating caps (SPEC.md § 5.6): the age a rating is read as, the age of a title
/// or a homebrew for a cap, and whether a cap hides it. A server hides what is
/// above a token's cap everywhere; a client shows the cap its token carries
/// (the handshake's `account.rating_cap`). Test vectors:
/// `vectors/rating-caps.json`.
library;

import 'generated/models.dart' show Rating, RatingCap;

/// The age each rating of each system is read as (SPEC.md § 5.6).
const Map<String, Map<String, int>> ratingAges = {
  'PEGI': {'3': 3, '7': 7, '12': 12, '16': 16, '18': 18},
  'ESRB': {'EC': 3, 'E': 6, 'E10+': 10, 'T': 13, 'M': 17, 'AO': 18},
  'CERO': {'A': 0, 'B': 12, 'C': 15, 'D': 17, 'Z': 18},
  'USK': {'0': 0, '6': 6, '12': 12, '16': 16, '18': 18},
  'ACB': {'G': 0, 'PG': 8, 'M': 15, 'MA15+': 15, 'R18+': 18, 'X18+': 18},
  'CLASSIND': {'L': 0, '10': 10, '12': 12, '14': 14, '16': 16, '18': 18},
  'GRAC': {'ALL': 0, '12': 12, '15': 15, '18': 18},
};

/// The age of one rating; `null` for a system or a rating the table does not list.
int? ratingAge(String system, String rating) => ratingAges[system]?[rating];

/// The age a cap allows: its `age`, or its rating's; `null` when the table
/// cannot read it.
int? capAge(RatingCap cap) {
  final age = cap.age;
  if (age != null) {
    return age;
  }
  final system = cap.system, rating = cap.rating;
  return system != null && rating != null ? ratingAge(system, rating) : null;
}

bool _hidesUnrated(RatingCap cap) => cap.unrated == 'hide';

/// The one cap that holds both [a] and [b] (a token's and its account's): the
/// lower age, and `hide` for the unrated when either hides them. A cap the
/// table cannot read hides everything rated (see [hiddenByCap]), so it is the
/// stricter; between equal ages [a] stays. `null` is no cap.
RatingCap? stricterCap(RatingCap? a, RatingCap? b) {
  if (a == null) return b;
  if (b == null) return a;
  final hide = _hidesUnrated(a) || _hidesUnrated(b);
  final ageA = capAge(a), ageB = capAge(b);
  final chosen = ageA == null || (ageB != null && ageA <= ageB) ? a : b;
  if (hide && !_hidesUnrated(chosen)) {
    return RatingCap(
      age: chosen.age,
      system: chosen.system,
      rating: chosen.rating,
      unrated: 'hide',
      extra: chosen.extra,
    );
  }
  return chosen;
}

/// The age of what has [ratings], for [cap]: its rating of the cap's system
/// when it has one the table reads, otherwise the highest age of its ratings
/// the table reads; `null` when it is unrated.
int? ageOf(List<Rating> ratings, [RatingCap? cap]) {
  int? highest(String? only) {
    int? best;
    for (final r in ratings) {
      if (only != null && r.system != only) continue;
      final age = ratingAge(r.system, r.rating);
      if (age != null && (best == null || age > best)) best = age;
    }
    return best;
  }

  final system = cap?.system;
  return (system == null ? null : highest(system)) ?? highest(null);
}

/// Whether a token of [cap] must not see what has [ratings] (SPEC.md § 5.6):
/// above the cap's age, or unrated with `unrated` `hide`. A cap the table cannot
/// read hides everything rated, so that it never loosens.
bool hiddenByCap(List<Rating> ratings, [RatingCap? cap]) {
  if (cap == null) {
    return false;
  }
  final age = ageOf(ratings, cap);
  if (age == null) {
    return _hidesUnrated(cap);
  }
  final limit = capAge(cap);
  return limit == null || age > limit;
}

/// Why [cap] is not a rating cap (SPEC.md § 5.6); `null` when it is one.
String? capProblem(RatingCap cap) {
  if (cap.extra.isNotEmpty) {
    return 'a rating cap is {age} or {system, rating}, and unrated';
  }
  final unrated = cap.unrated;
  if (unrated != null && unrated != 'show' && unrated != 'hide') {
    return 'unrated is show or hide';
  }
  final age = cap.age, system = cap.system, rating = cap.rating;
  if (age != null && system == null && rating == null) {
    return age >= 0 && age <= 99
        ? null
        : "a rating cap's age is 0 to 99, alone";
  }
  if (age != null) {
    return "a rating cap's age is 0 to 99, alone";
  }
  if (system != null && rating != null) {
    return ratingAge(system, rating) != null
        ? null
        : "a rating cap's rating is one of its system's table";
  }
  return 'a rating cap is an age, or a system and its rating';
}
