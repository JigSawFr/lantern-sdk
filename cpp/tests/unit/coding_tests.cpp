// Content codings of the server's JSON (§ 2.1): the choice of Accept-Encoding,
// and what zstd and br write read back by libzstd's and libbrotli's decoders.
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <lantern/coding.hpp>
#include <lantern/inflate.hpp>

#if defined(LANTERN_HAS_ZSTD)
#include <zstd.h>
#endif
#if defined(LANTERN_HAS_BROTLI)
#include <brotli/decode.h>
#endif

using namespace lantern;

namespace
{

std::string sample()
{
    std::string json = R"({"schema":1,"items":[)";
    for (int i = 0; i < 200; ++i)
        json += R"({"id":"a_)" + std::to_string(i) + R"(","title":"Title number )" + std::to_string(i)
            + R"("},)";
    json += R"({}]})";
    return json;
}

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

} // namespace

TEST_CASE("coding: names and what this build writes")
{
    CHECK(coding_name(ContentCoding::br) == "br");
    CHECK(coding_name(ContentCoding::zstd) == "zstd");
    CHECK(coding_name(ContentCoding::gzip) == "gzip");
    CHECK(coding_name(ContentCoding::identity) == "identity");
    CHECK(coding_available(ContentCoding::gzip));
    CHECK(coding_available(ContentCoding::identity));
}

TEST_CASE("coding: Accept-Encoding picks the highest weight, br then zstd then gzip on a tie")
{
    const ContentCoding top = coding_available(ContentCoding::br) ? ContentCoding::br
        : coding_available(ContentCoding::zstd)                   ? ContentCoding::zstd
                                                                  : ContentCoding::gzip;
    CHECK(choose_coding("") == ContentCoding::identity);
    CHECK(choose_coding("identity") == ContentCoding::identity);
    CHECK(choose_coding("deflate, compress") == ContentCoding::identity);
    CHECK(choose_coding("gzip") == ContentCoding::gzip);
    CHECK(choose_coding("x-gzip") == ContentCoding::gzip);
    CHECK(choose_coding("gzip, zstd, br") == top);
    CHECK(choose_coding("BR, ZSTD, GZIP") == top);
    CHECK(choose_coding("*") == top);
    CHECK(choose_coding("*;q=0") == ContentCoding::identity);
    CHECK(choose_coding("gzip;q=0.5, *;q=0.1") == ContentCoding::gzip);
    CHECK(choose_coding("gzip;q=0, *") != ContentCoding::gzip);
    CHECK(choose_coding("br;q=0, zstd;q=0, gzip;q=0") == ContentCoding::identity);
    CHECK(choose_coding("gzip;q=abc") == ContentCoding::identity);
    CHECK(choose_coding("identity;q=1, gzip;q=0.5") == ContentCoding::identity);
    CHECK(choose_coding("identity;q=0.5, gzip;q=0.5") == ContentCoding::gzip);
    CHECK(choose_coding("gzip;q=0.8, zstd;q=0.9")
        == (coding_available(ContentCoding::zstd) ? ContentCoding::zstd : ContentCoding::gzip));
    CHECK(choose_coding("gzip;q=0.8, br;q=0.9")
        == (coding_available(ContentCoding::br) ? ContentCoding::br : ContentCoding::gzip));
    // what the build does not write is never chosen
    if (!coding_available(ContentCoding::br))
        CHECK(choose_coding("br") == ContentCoding::identity);
    if (!coding_available(ContentCoding::zstd))
        CHECK(choose_coding("zstd") == ContentCoding::identity);
}

TEST_CASE("coding: gzip, zstd and br read back")
{
    const std::string json = sample();

    String zipped;
    REQUIRE(compress(ContentCoding::gzip, bytes_of(json), zipped));
    String back;
    REQUIRE(gunzip(std::as_bytes(std::span(zipped.data(), zipped.size())), 1U << 20U, back));
    CHECK(std::string_view(back) == json);

    CHECK_FALSE(compress(ContentCoding::identity, bytes_of(json), zipped));

    String packed;
    if (coding_available(ContentCoding::zstd))
    {
        REQUIRE(compress(ContentCoding::zstd, bytes_of(json), packed));
        CHECK(packed.size() < json.size());
#if defined(LANTERN_HAS_ZSTD)
        std::string out(json.size(), '\0');
        CHECK(ZSTD_decompress(out.data(), out.size(), packed.data(), packed.size()) == json.size());
        CHECK(out == json);
#endif
    }
    else
        CHECK_FALSE(compress(ContentCoding::zstd, bytes_of(json), packed));

    String shrunk;
    if (coding_available(ContentCoding::br))
    {
        REQUIRE(compress(ContentCoding::br, bytes_of(json), shrunk));
        CHECK(shrunk.size() < json.size());
#if defined(LANTERN_HAS_BROTLI)
        std::string out(json.size(), '\0');
        std::size_t size = out.size();
        CHECK(BrotliDecoderDecompress(shrunk.size(), reinterpret_cast<const std::uint8_t*>(shrunk.data()),
                  &size, reinterpret_cast<std::uint8_t*>(out.data()))
            == BROTLI_DECODER_RESULT_SUCCESS);
        CHECK(size == json.size());
        CHECK(out == json);
#endif
    }
    else
        CHECK_FALSE(compress(ContentCoding::br, bytes_of(json), shrunk));
}

TEST_CASE("coding: an empty body and one appended after other bytes")
{
    String out = "head:";
    if (coding_available(ContentCoding::zstd))
    {
        REQUIRE(compress(ContentCoding::zstd, {}, out));
        CHECK(out.starts_with("head:"));
        CHECK(out.size() > 5);
    }
    String out2 = "head:";
    if (coding_available(ContentCoding::br))
    {
        REQUIRE(compress(ContentCoding::br, {}, out2));
        CHECK(out2.starts_with("head:"));
    }
}
