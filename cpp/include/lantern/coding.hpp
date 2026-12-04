// The content codings a server writes for a JSON answer (SPEC.md § 2.1):
// br, zstd and gzip, chosen by the client's `Accept-Encoding`. gzip is the
// library's own (lantern/deflate.hpp) and is always there; zstd and br come
// from libzstd and libbrotli, linked when the build found them
// (`LANTERN_ZSTD`, `LANTERN_BROTLI`: cmake/LanternCompression.cmake). A build
// without them offers the codings it has and nothing else.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <lantern/memory.hpp>

namespace lantern
{

enum class ContentCoding : std::uint8_t
{
    identity, // sent as it is
    gzip,
    zstd,
    br,
};

// The name in `Accept-Encoding` and `Content-Encoding`; "identity" for none.
[[nodiscard]] std::string_view coding_name(ContentCoding coding) noexcept;

// Whether this build can write `coding` (identity and gzip always).
[[nodiscard]] bool coding_available(ContentCoding coding) noexcept;

// The coding an `Accept-Encoding` header (RFC 9110 § 12.5.3) asks for among
// those this build writes: the highest q-value, `*` standing for the codings
// not named, a tie going to br, then zstd, then gzip; a coding is never
// chosen below `identity` when the client names it, nor at q=0. A q-value
// that is malformed counts as 0. `identity` when the client takes none.
[[nodiscard]] ContentCoding choose_coding(std::string_view accept_encoding) noexcept;

// Appends `data` written as `coding` to `output`; false (and `output` as it
// was) when the coding is identity, not available, or the encoder fails.
[[nodiscard]] bool compress(ContentCoding coding, std::span<const std::byte> data, String& output);

} // namespace lantern
