#include <lantern/coding.hpp>

#include <algorithm>
#include <array>
#include <utility>

#include <lantern/deflate.hpp>

#if defined(LANTERN_HAS_ZSTD)
#include <zstd.h>
#endif
#if defined(LANTERN_HAS_BROTLI)
#include <brotli/encode.h>
#endif

namespace lantern
{

namespace
{

// A q-value as thousandths: "0", "0.5", "1.000"; -1 when it is not one.
int quality(std::string_view text) noexcept
{
    if (text.empty() || (text[0] != '0' && text[0] != '1'))
        return -1;
    const int whole = text[0] - '0';
    if (text.size() == 1)
        return whole * 1000;
    if (text[1] != '.' || text.size() > 5)
        return -1;
    int fraction = 0;
    int scale    = 100;
    for (std::size_t i = 2; i < text.size(); ++i)
    {
        if (text[i] < '0' || text[i] > '9')
            return -1;
        fraction += (text[i] - '0') * scale;
        scale /= 10;
    }
    if (whole == 1 && fraction != 0)
        return -1;
    return (whole * 1000) + fraction;
}

std::string_view trimmed(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}

// `text` equals `lower` (written in lower case) apart from case.
bool same_name(std::string_view text, std::string_view lower) noexcept
{
    if (text.size() != lower.size())
        return false;
    for (std::size_t i = 0; i < text.size(); ++i)
    {
        const char c = text[i] >= 'A' && text[i] <= 'Z' ? static_cast<char>(text[i] - 'A' + 'a') : text[i];
        if (c != lower[i])
            return false;
    }
    return true;
}

// The q-value among the parameters of one coding (1000 when it has none).
int coding_quality(std::string_view params) noexcept
{
    int q = 1000;
    while (!params.empty())
    {
        const std::size_t next      = params.find(';');
        const std::string_view pair = trimmed(params.substr(0, next));
        params = next == std::string_view::npos ? std::string_view {} : params.substr(next + 1);
        const std::size_t equals = pair.find('=');
        if (equals != std::string_view::npos && same_name(trimmed(pair.substr(0, equals)), "q"))
            q = std::max(quality(trimmed(pair.substr(equals + 1))), 0);
    }
    return q;
}

// What an Accept-Encoding header allows, in thousandths, per coding
struct Weights
{
    int gzip     = 0;
    int zstd     = 0;
    int br       = 0;
    int identity = 0;
};

Weights weigh(std::string_view accept_encoding) noexcept
{
    int gzip     = -1; // gzip or x-gzip
    int zstd     = -1;
    int br       = -1;
    int star     = -1;
    int identity = -1;
    while (!accept_encoding.empty())
    {
        const std::size_t comma     = accept_encoding.find(',');
        const std::string_view item = trimmed(accept_encoding.substr(0, comma));
        accept_encoding
            = comma == std::string_view::npos ? std::string_view {} : accept_encoding.substr(comma + 1);
        const std::size_t semi        = item.find(';');
        const std::string_view coding = trimmed(item.substr(0, semi));
        const int q = semi == std::string_view::npos ? 1000 : coding_quality(item.substr(semi + 1));
        if (same_name(coding, "gzip") || same_name(coding, "x-gzip"))
            gzip = std::max(gzip, q);
        else if (same_name(coding, "zstd"))
            zstd = std::max(zstd, q);
        else if (same_name(coding, "br"))
            br = std::max(br, q);
        else if (coding == "*")
            star = std::max(star, q);
        else if (same_name(coding, "identity"))
            identity = std::max(identity, q);
    }
    const auto allowed = [star](int named) { return named >= 0 ? named : std::max(star, 0); };
    return {
        .gzip = allowed(gzip), .zstd = allowed(zstd), .br = allowed(br), .identity = std::max(identity, 0)
    };
}

} // namespace

std::string_view coding_name(ContentCoding coding) noexcept
{
    switch (coding)
    {
        case ContentCoding::gzip:
            return "gzip";
        case ContentCoding::zstd:
            return "zstd";
        case ContentCoding::br:
            return "br";
        case ContentCoding::identity:
            break;
    }
    return "identity";
}

bool coding_available(ContentCoding coding) noexcept
{
    switch (coding)
    {
        case ContentCoding::identity:
        case ContentCoding::gzip:
            return true;
        case ContentCoding::zstd:
#if defined(LANTERN_HAS_ZSTD)
            return true;
#else
            return false;
#endif
        case ContentCoding::br:
#if defined(LANTERN_HAS_BROTLI)
            return true;
#else
            return false;
#endif
    }
    return false;
}

ContentCoding choose_coding(std::string_view accept_encoding) noexcept
{
    const Weights weights = weigh(accept_encoding);
    // br, then zstd, then gzip: the first of the highest weight
    const std::array<std::pair<ContentCoding, int>, 3> candidates { {
        { ContentCoding::br, weights.br },
        { ContentCoding::zstd, weights.zstd },
        { ContentCoding::gzip, weights.gzip },
    } };
    ContentCoding best = ContentCoding::identity;
    int best_weight    = 0;
    for (const auto& [coding, weight] : candidates)
        if (coding_available(coding) && weight > best_weight && weight >= weights.identity)
        {
            best        = coding;
            best_weight = weight;
        }
    return best;
}

bool accepts_gzip(std::string_view accept_encoding) noexcept
{
    const Weights weights = weigh(accept_encoding);
    return weights.gzip > 0 && weights.gzip >= weights.identity;
}

bool compress(ContentCoding coding, std::span<const std::byte> data, String& output)
{
    switch (coding)
    {
        case ContentCoding::gzip:
            gzip(data, output);
            return true;
        case ContentCoding::zstd:
        {
#if defined(LANTERN_HAS_ZSTD)
            // Level 3, libzstd's own default: JSON gains little from more
            const std::size_t bound = ZSTD_compressBound(data.size());
            const std::size_t start = output.size();
            output.resize(start + bound);
            const std::size_t written
                = ZSTD_compress(output.data() + start, bound, data.data(), data.size(), 3);
            if (ZSTD_isError(written) != 0)
            {
                output.resize(start);
                return false;
            }
            output.resize(start + written);
            return true;
#else
            return false;
#endif
        }
        case ContentCoding::br:
        {
#if defined(LANTERN_HAS_BROTLI)
            // Quality 4 and a 4 MiB window: JSON gains little from more, and it
            // costs a request's time (the same as the Rust server)
            const std::size_t bound = BrotliEncoderMaxCompressedSize(data.size());
            if (bound == 0)
                return false;
            const std::size_t start = output.size();
            output.resize(start + bound);
            std::size_t written = bound;
            const auto* input   = reinterpret_cast<const std::uint8_t*>(data.data());
            auto* target        = reinterpret_cast<std::uint8_t*>(output.data() + start);
            if (BrotliEncoderCompress(4, 22, BROTLI_MODE_TEXT, data.size(), input, &written, target)
                == BROTLI_FALSE)
            {
                output.resize(start);
                return false;
            }
            output.resize(start + written);
            return true;
#else
            return false;
#endif
        }
        case ContentCoding::identity:
            break;
    }
    return false;
}

} // namespace lantern
