// Text as SPEC.md § 2.3 compares it: Unicode's canonical caseless match (The
// Unicode Standard § 3.13, D145), which is NFD, default case folding, then
// NFD again, so that `É` and `é`, or `ß` and `ss`, are the same name. A
// listing sorted by name is sorted by these keys, as bytes (§ 6.2, § 8.5).
//
// The tables are Unicode's (Python's `unicodedata`, tools/gen_unicode.py),
// the same the specification's conformance suite compares with. An invalid
// UTF-8 byte is read as U+FFFD.
#pragma once

#include <string_view>

#include <lantern/memory.hpp>

namespace lantern
{

// The canonical caseless match key of `text`: two names are the same when
// their keys are equal.
[[nodiscard]] String caseless(std::string_view text, const Allocator& allocator = {});

// Whether `a` sorts before `b` by their keys; the same keys are ordered by
// `id_a` and `id_b` as bytes. This is the order of a listing by name.
[[nodiscard]] bool name_before(
    std::string_view a, std::string_view id_a, std::string_view b, std::string_view id_b);

} // namespace lantern
