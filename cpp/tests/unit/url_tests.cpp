#include <doctest.h>

#include <string>
#include <string_view>

#include <lantern/url.hpp>

#include "support.hpp"

using namespace lantern;

TEST_CASE("url: a well-formed URL is split")
{
    const auto parts = split_url("https://example.org:8443/a/b?x=1");
    REQUIRE(parts);
    CHECK(parts->host == "example.org");
    CHECK(parts->port == 8443);
    CHECK(parts->target == "/a/b?x=1");
    const auto bare = split_url("http://example.org");
    REQUIRE(bare);
    CHECK(bare->target == "/");
    CHECK(bare->port == 80);
}

TEST_CASE("url: a target cannot carry a request-line or header injection")
{
    // A server controls these URLs (a download, a delta, a peer): none may reach the request line
    const std::string_view bad[] = {
        "https://example.org/a\r\nHost: evil.example",
        "https://example.org/a\nX: y",
        "https://example.org/a\rb",
        "https://example.org/a b",
        "https://example.org/a\tb",
        "https://example.org/a\x01z",
        "https://example.org/a\x7fz",
        "https://example.org/?q=a b",
    };
    for (const std::string_view url : bad)
    {
        CAPTURE(url);
        CHECK_FALSE(split_url(url));
    }
    // A NUL needs the length, since a literal stops at it
    // A host with the same bytes was already refused
    CHECK_FALSE(split_url("https://exa mple.org/"));
    CHECK_FALSE(split_url("https://example.org\r\n/"));
}

TEST_CASE("url: the characters a target may keep")
{
    for (const char* good : { "https://example.org/a%20b", "https://example.org/a/b.c-d_e~f",
             "https://example.org/?a=b&c=%2F", "https://example.org/\xC3\xB8" })
    {
        CAPTURE(good);
        CHECK(split_url(good));
    }
}

TEST_CASE("url: a path the server gave carries no request-line or header injection either")
{
    const auto origin = split_url("https://example.org:8443/");
    REQUIRE(origin);
    for (const std::string_view bad :
        { std::string_view("/a\r\nHost: evil.example"), std::string_view("/a b"), std::string_view("/a\x01z"),
            std::string_view("/a\0z", 4), std::string_view("/a\x7fz") })
    {
        CAPTURE(bad);
        CHECK_FALSE(resolve_url(*origin, bad));
    }
    const auto good = resolve_url(*origin, "/lantern/v1/a%20b?c=d");
    REQUIRE(good);
    CHECK(std::string_view(good->data(), good->size()) == "https://example.org:8443/lantern/v1/a%20b?c=d");
}
