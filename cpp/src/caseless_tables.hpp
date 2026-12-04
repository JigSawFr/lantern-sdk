// The tables of caseless() (src/generated/unicode_tables.cpp, from tools/gen_unicode.py).
#pragma once

#include <cstddef>
#include <cstdint>

namespace lantern::detail
{

// A code point and what it becomes: `count` code points from `first` of the table's pool.
struct UnicodeMapping
{
    char32_t cp;
    std::uint32_t first;
    std::uint32_t count;
};

// The code points of [first, last] have the canonical combining class `cls`.
struct CombiningRange
{
    char32_t first;
    char32_t last;
    std::uint8_t cls;
};

// The Unicode version the tables are from ("15.1.0").
extern const char* const unicode_version;
extern const UnicodeMapping decompositions[];
extern const std::size_t decomposition_count;
extern const char32_t decomposition_pool[];
extern const UnicodeMapping case_foldings[];
extern const std::size_t case_folding_count;
extern const char32_t case_folding_pool[];
extern const CombiningRange combining_classes[];
extern const std::size_t combining_class_count;

} // namespace lantern::detail
