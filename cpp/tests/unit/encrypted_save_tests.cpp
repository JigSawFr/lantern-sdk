// The encrypted backups' edges that the specification's vectors do not
// reach: a phrase pasted with line breaks, sizes at the top of 64 bits,
// and what a failed read leaves in memory.
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <vector>

#include "support.hpp"

using namespace lantern;

namespace
{

// A source that writes a few bytes of the archive, then fails.
class HalfSource final : public UploadSource
{
  public:
    std::byte* seen    = nullptr;
    std::size_t length = 0;
    Result<void> read(std::uint64_t, std::span<std::byte> out) override
    {
        seen   = out.data();
        length = out.size();
        std::ranges::fill(out, std::byte { 0xAA });
        return fail(Category::transport, "the archive's file went away");
    }
};

} // namespace

TEST_CASE("encrypted saves: a phrase pasted with line breaks reads as the one typed")
{
    const auto key    = SaveKey::from_bytes({ 1, 2, 3, 4, 5, 6, 7, 8, 9 });
    const auto phrase = key.phrase();
    const std::string_view text(phrase.data(), phrase.size());
    std::string wrapped(text.substr(0, 28));
    wrapped += "\r\n";
    wrapped += text.substr(28);
    wrapped += "\n";
    const auto pasted = SaveKey::from_phrase(wrapped);
    REQUIRE(pasted);
    CHECK(pasted->bytes() == key.bytes());
    // Anything else outside the alphabet is still refused
    CHECK_FALSE(SaveKey::from_phrase(std::string(text) + "!"));
}

TEST_CASE("encrypted saves: sizes at the top of 64 bits do not wrap")
{
    constexpr auto top = std::numeric_limits<std::uint64_t>::max();
    // 2^64 - 1 bytes hold 2^48 chunks, the last one short
    CHECK(save_chunk_count(top) == (std::uint64_t { 1 } << 48U));
    CHECK(save_chunk_count(top - save_chunk_size + 1) == (std::uint64_t { 1 } << 48U) - 1);
    std::array<std::byte, 1> one {};
    class Never final : public UploadSource
    {
      public:
        Result<void> read(std::uint64_t, std::span<std::byte>) override { return {}; }
    } never;
    const auto key    = SaveKey::from_bytes({});
    const auto header = make_save_header(key, FileKey {}, WrapNonce {});
    const auto source = EncryptingSource::create(key, header, never, top);
    REQUIRE_FALSE(source);
    CHECK(source.error().category() == Category::limit);
    CHECK(one.size() == 1);
}

TEST_CASE("encrypted saves: a failed read leaves no clear bytes of the archive in the buffer")
{
    const auto key    = SaveKey::from_bytes({});
    const auto header = make_save_header(key, FileKey {}, WrapNonce {});
    HalfSource archive;
    auto source = EncryptingSource::create(key, header, archive, 1000);
    REQUIRE(source);
    std::array<std::byte, 16> out {};
    CHECK_FALSE(source->read(save_header_size, out));
    REQUIRE(archive.seen != nullptr);
    for (std::size_t i = 0; i < archive.length; ++i)
        CHECK(archive.seen[i] == std::byte { 0 });
}

namespace
{
// An archive in memory that another hand can change.
class MemorySource final : public UploadSource
{
  public:
    std::vector<std::byte> bytes;
    Result<void> read(std::uint64_t offset, std::span<std::byte> out) override
    {
        std::ranges::copy(
            std::span<const std::byte>(bytes).subspan(static_cast<std::size_t>(offset), out.size()),
            out.begin());
        return {};
    }
};
} // namespace

TEST_CASE("encrypted saves: an archive that changes between two passes is refused (L-9.4-10, L-9.4-11)")
{
    const auto key    = SaveKey::from_bytes({ 5 });
    const auto header = make_save_header(key, FileKey {}, WrapNonce {});
    MemorySource archive;
    archive.bytes.assign(save_chunk_size + 600, std::byte { 7 });
    auto source = EncryptingSource::create(key, header, archive, archive.bytes.size());
    REQUIRE(source);
    const auto digest = source->digest(); // the digest's pass
    REQUIRE(digest);
    std::vector<std::byte> out(static_cast<std::size_t>(source->size()));
    REQUIRE(source->read(0, out)); // the sending's pass: the same bytes
    archive.bytes[save_chunk_size + 5] = std::byte { 8 }; // the last chunk changes
    std::array<std::byte, 16> head {};
    CHECK(source->read(save_header_size, head)); // the first chunk is as it was
    const auto again = source->read(0, out);
    REQUIRE_FALSE(again);
    CHECK(again.error().category() == Category::integrity);
}
