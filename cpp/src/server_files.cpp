// The files and the images of the library (SPEC.md § 6.6, § 7.1).
#include <lantern/server.hpp>

#include <algorithm>

#include <lantern/byte_range.hpp>
#include <lantern/digest.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ProblemError;
using detail::ServerState;

namespace
{

// Whether a title shows the image of that name: its url ends with
// /v1/media/<name> (§ 7.1).
bool shows_media(const Title& title, std::string_view suffix) noexcept
{
    const auto shown = [&](const std::optional<Image>& image)
    { return image && !image->external.value_or(false) && std::string_view(image->url).ends_with(suffix); };
    return shown(title.icon) || shown(title.banner)
        || std::ranges::any_of(title.screenshots, [&](const Image& image)
            { return !image.external.value_or(false) && std::string_view(image.url).ends_with(suffix); });
}

} // namespace

namespace detail
{

// GET <base>/v1/files/<name> (§ 6.6): the whole file or one range of it,
// with the validators and the digest of the whole file on every answer.
Answer serve_library_file(const ServerState& state, const ServerRequest& request, const LibraryFile& file)
{
    ServerResponse response(state.allocator);
    detail::caching_headers(response.headers, request);
    const auto hex = to_hex(file.sha256);
    String etag(state.allocator);
    etag.push_back('"');
    etag.append(hex.data(), 32);
    etag.push_back('"');
    String repr(state.allocator);
    format_digest_field(file.sha256, repr);
    response.headers.set("Content-Type", file.content_type);
    response.headers.set("Accept-Ranges", "bytes");
    response.headers.set("ETag", etag);
    response.headers.set("Repr-Digest", repr);

    // If-None-Match comes before any Range (RFC 9110 § 13.2.2): the tag the 200 would carry, or `*`, answers
    // 304 with the same validators and no body (§ 14, L-14-1)
    if (const auto given = request.header("If-None-Match"); given && detail::etag_matches(*given, etag))
    {
        response.status = 304;
        response.headers.erase("Content-Type");
        response.headers.set("Content-Length", "0");
        return response;
    }

    std::uint64_t first = 0;
    std::uint64_t last  = file.size == 0 ? 0 : file.size - 1;
    const auto asked    = request.header("Range");
    const auto if_range = request.header("If-Range");
    if (asked && (!if_range || detail::trim(*if_range) == etag))
    {
        const RangeParse range = parse_range_header(*asked, file.size);
        if (range.verdict == RangeVerdict::unsatisfiable)
        {
            String why("The file is ", state.allocator);
            why.append(detail::number_text(file.size, state.allocator));
            why.append(" bytes.");
            ProblemError error
                = detail::make_problem(state, 416, Code::bad_request, why, "Range not satisfiable");
            String content_range("bytes */", state.allocator);
            content_range.append(detail::number_text(file.size, state.allocator));
            error.headers.set("Content-Range", content_range);
            return std::unexpected(std::move(error));
        }
        if (range.verdict == RangeVerdict::satisfiable)
        {
            first           = range.first;
            last            = range.last;
            response.status = 206;
            String content_range("bytes ", state.allocator);
            content_range.append(detail::number_text(first, state.allocator));
            content_range.push_back('-');
            content_range.append(detail::number_text(last, state.allocator));
            content_range.push_back('/');
            content_range.append(detail::number_text(file.size, state.allocator));
            response.headers.set("Content-Range", content_range);
        }
    }
    const std::uint64_t length = file.size == 0 ? 0 : last - first + 1;
    response.headers.set("Content-Length", detail::number_text(length, state.allocator));
    if (request.method != "HEAD" && length != 0)
        response.file = ServerFile { file.reader, first, length };
    return response;
}

// GET <base>/v1/files/<name> (§ 6.6).
Answer file_route(const ServerState& state, const ServerRequest& request, const detail::Caller& caller,
    std::string_view name)
{
    const auto cap = detail::CapFilter::of(state, caller);
    if (!cap)
        return std::unexpected(cap.error());
    const auto hidden = detail::file_hidden(state, *cap, name);
    if (!hidden)
        return std::unexpected(hidden.error());
    if (*hidden)
        return std::unexpected(detail::not_found(state, "No such file; read the app again."));
    auto found = state.library->file(name, state.allocator);
    if (!found)
        return std::unexpected(detail::internal_error(state));
    if (!*found)
        return std::unexpected(detail::not_found(state, "No such file; read the app again."));
    return serve_library_file(state, request, **found);
}

// GET <base>/v1/media/<name> (§ 7.1, L-7.1-2): an image of a title, on this
// origin, named by its content, so that it is kept for good (L-14-5).
Answer media_route(const ServerState& state, const ServerRequest& request, const detail::Caller& caller,
    std::string_view name)
{
    // A title above the caller's rating cap does not show its images (§ 12)
    const auto cap = detail::CapFilter::of(state, caller);
    if (!cap)
        return std::unexpected(cap.error());
    String suffix("/v1/media/", state.allocator);
    suffix.append(name);
    auto titles = state.library->titles(
        request.header("Accept-Language").value_or(std::string_view {}), state.allocator);
    if (!titles)
        return std::unexpected(detail::internal_error(state));
    if (std::ranges::none_of(*titles,
            [&](const Title& title) { return !cap->hides(title.ratings) && shows_media(title, suffix); }))
        return std::unexpected(detail::not_found(state, "No such image."));
    auto found = state.library->media(name, state.allocator);
    if (!found)
        return std::unexpected(detail::internal_error(state));
    if (!*found)
        return std::unexpected(detail::not_found(state, "No such image."));
    auto served = serve_library_file(state, request, **found);
    if (served && served->status < 300)
    {
        served->headers.set("Cache-Control",
            request.header("Authorization") ? "private, max-age=31536000, immutable"
                                            : "public, max-age=31536000, immutable");
    }
    return served;
}

} // namespace detail

} // namespace lantern
