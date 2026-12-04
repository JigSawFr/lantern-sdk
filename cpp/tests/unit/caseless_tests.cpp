// Names compared as SPEC.md § 2.3 compares them (include/lantern/caseless.hpp): NFD, default case folding,
// NFD, against what Python's unicodedata gives (the conformance suite's own comparison).
#include <doctest.h>

#include <string>
#include <string_view>

#include <lantern/caseless.hpp>

using namespace lantern;

TEST_CASE("caseless: ASCII is lower-cased and nothing else")
{
    CHECK(caseless("Frostline Tales 2") == "frostline tales 2");
    CHECK(caseless("").empty());
    CHECK(caseless("MiXeD-123_x") == "mixed-123_x");
}

TEST_CASE("caseless: the same name whatever its case or its composition")
{
    CHECK(caseless("\xC3\x89"
                   "clair")
        == caseless("\xC3\xA9"
                    "CLAIR")); // É é
    CHECK(caseless("\xC3\x89"
                   "clair")
        == caseless("E\xCC\x81"
                    "clair")); // É as E and a combining acute
    CHECK(caseless("Stra\xC3\x9F"
                   "e")
        == caseless("STRASSE")); // ß is ss
    CHECK(caseless("\xE1\xBA\x9E") == "ss"); // ẞ
    CHECK(caseless("\xC4\xB0") == "i\xCC\x87"); // İ is i and a combining dot above
    CHECK(caseless("\xE2\x84\xAA") == "k"); // the Kelvin sign
    CHECK(caseless("\xCE\xA3") == caseless("\xCF\x82")); // Σ and the final ς fold to σ
}

TEST_CASE("caseless: a Hangul syllable is its jamo")
{
    CHECK(caseless("\xED\x95\x9C") == "\xE1\x84\x92\xE1\x85\xA1\xE1\x86\xAB"); // 한
}

TEST_CASE("caseless: marks are put in canonical order")
{
    // a, dot below (class 220), dot above (class 230) in either order
    CHECK(caseless("a\xCC\x87\xCC\xA3") == caseless("a\xCC\xA3\xCC\x87"));
    CHECK(caseless("a\xCC\x87\xCC\xA3") == "a\xCC\xA3\xCC\x87");
}

TEST_CASE("caseless: a byte that is not UTF-8 is read as the replacement character")
{
    CHECK(caseless("a\xFF"
                   "b")
        == "a\xEF\xBF\xBD"
           "b");
    CHECK(caseless("\xC0\x80") == "\xEF\xBF\xBD\xEF\xBF\xBD"); // an overlong form
    CHECK(caseless("\xED\xA0\x80") == "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"); // a surrogate
}

TEST_CASE("name_before: by caseless key, then by id as bytes")
{
    CHECK(name_before("apple", "1", "Zebra", "0"));
    CHECK_FALSE(name_before("Zebra", "0", "apple", "1"));
    // É is e and a mark: after eclair, before zebra (a sort by ASCII case folding would put it last)
    CHECK(name_before("eclair", "b",
        "\xC3\x89"
        "clair",
        "a"));
    CHECK(name_before("\xC3\x89"
                      "clair",
        "a", "Zebra", "a"));
    // the same name: the id decides
    CHECK(name_before("Frost", "a", "frost", "b"));
    CHECK_FALSE(name_before("Frost", "b", "frost", "a"));
    CHECK_FALSE(name_before("Frost", "a", "frost", "a"));
}
