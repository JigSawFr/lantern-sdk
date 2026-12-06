// The cache of compressed documents (§ 2.1): kept by digest and coding, bounded.
#include <doctest.h>

#include <cstdint>

#include "../../src/compression_cache.hpp"

using namespace lantern;

namespace
{

Digest digest_of(std::uint8_t n)
{
    Digest d {};
    d.fill(n);
    return d;
}

} // namespace

TEST_CASE("a document is kept by its digest and its coding")
{
    CompressionCache cache(Allocator {});
    String out(Allocator {});
    CHECK_FALSE(cache.find(digest_of(1), ContentCoding::gzip, out));
    cache.store(digest_of(1), ContentCoding::gzip, String("packed", Allocator {}));
    REQUIRE(cache.find(digest_of(1), ContentCoding::gzip, out));
    CHECK(out == "packed");
    CHECK_FALSE(cache.find(digest_of(1), ContentCoding::br, out));
    CHECK_FALSE(cache.find(digest_of(2), ContentCoding::gzip, out));
}

TEST_CASE("a second store of the same document keeps the first")
{
    CompressionCache cache(Allocator {});
    cache.store(digest_of(1), ContentCoding::gzip, String("one", Allocator {}));
    cache.store(digest_of(1), ContentCoding::gzip, String("two", Allocator {}));
    String out(Allocator {});
    REQUIRE(cache.find(digest_of(1), ContentCoding::gzip, out));
    CHECK(out == "one");
    CHECK(cache.size() == 1);
}

TEST_CASE("the oldest entries go out first, by count and by bytes")
{
    CompressionCache cache(Allocator {});
    for (std::size_t n = 0; n <= CompressionCache::max_entries; ++n)
        cache.store(digest_of(static_cast<std::uint8_t>(n)), ContentCoding::gzip, String("x", Allocator {}));
    CHECK(cache.size() == CompressionCache::max_entries);
    String out(Allocator {});
    CHECK_FALSE(cache.find(digest_of(0), ContentCoding::gzip, out));
    CHECK(cache.find(digest_of(1), ContentCoding::gzip, out));

    CompressionCache big(Allocator {});
    const String large(CompressionCache::max_entry, 'a', Allocator {});
    for (std::uint8_t n = 0; n < 8; ++n)
        big.store(digest_of(n), ContentCoding::gzip, large);
    CHECK(big.size() * CompressionCache::max_entry <= CompressionCache::max_bytes);
    CHECK_FALSE(big.find(digest_of(0), ContentCoding::gzip, out));
    CHECK(big.find(digest_of(7), ContentCoding::gzip, out));
}

TEST_CASE("an entry above the limit is not kept")
{
    CompressionCache cache(Allocator {});
    cache.store(
        digest_of(1), ContentCoding::gzip, String(CompressionCache::max_entry + 1, 'a', Allocator {}));
    CHECK(cache.size() == 0);
}
