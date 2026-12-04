// Writing a static library (§ 21): a library of callbacks as the files of a
// static library, into the app's own storage (a folder, a card, memory).
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <lantern/static_export.hpp>

#include "callbacks.hpp"

using namespace lantern_c;

namespace
{

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

lantern::Error failed(lantern_status status, const lantern_error& reported, std::string_view detail)
{
    return from_callback(status, &reported, lantern::Category::storage, detail);
}

} // namespace

// Where read_handshake() puts the lantern.json it found.
struct lantern_static_handshake_sink
{
    std::optional<lantern::String>* out;
    lantern::Allocator allocator;
};

// What an export wrote.
struct lantern_static_export_summary
{
    ResourceRef resource;
    lantern::StaticExportSummary summary;

    lantern_static_export_summary(Resource* memory, lantern::StaticExportSummary&& made)
        : resource(memory)
        , summary(std::move(made))
    {
    }
};

lantern::Result<std::optional<lantern::String>> lantern_static_sink::read_handshake(
    const lantern::Allocator& allocator)
{
    if (callbacks().read_handshake == nullptr)
        return std::optional<lantern::String> {};
    std::optional<lantern::String> out;
    lantern_static_handshake_sink sink { &out, allocator };
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().read_handshake(callbacks().user, &sink, &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to read lantern.json"));
    return out;
}

lantern::Result<bool> lantern_static_sink::has_tree()
{
    bool present                = false;
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().has_tree(callbacks().user, &present, &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to look for v1/"));
    return present;
}

lantern::Result<void> lantern_static_sink::remove_tree()
{
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().remove_tree(callbacks().user, &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to remove v1/"));
    return {};
}

lantern::Result<void> lantern_static_sink::begin(std::string_view path)
{
    // Every lantern_str the app gets is NUL-terminated: copied for the call
    const lantern::String given(path, lantern::Allocator(resource()));
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().begin(callbacks().user, view(given), &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to start a file"));
    return {};
}

lantern::Result<void> lantern_static_sink::append(std::span<const std::byte> bytes)
{
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().append(
        callbacks().user, reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size(), &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to write"));
    return {};
}

lantern::Result<void> lantern_static_sink::end(bool keep)
{
    lantern_error error         = fresh_error();
    const lantern_status status = callbacks().end(callbacks().user, keep, &error);
    if (status != LANTERN_OK)
        return std::unexpected(failed(status, error, "the app's static sink failed to end a file"));
    return {};
}

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
extern "C" {

LANTERN_API lantern_status lantern_static_handshake_sink_set(
    lantern_static_handshake_sink* sink, const uint8_t* bytes, size_t size)
{
    if (sink == nullptr || (bytes == nullptr && size > 0))
        return LANTERN_ERROR_USAGE;
    const std::string_view given = bytes == nullptr
        ? std::string_view()
        : std::string_view(reinterpret_cast<const char*>(bytes), size);
    sink->out->emplace(given, sink->allocator);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_static_sink_create(const lantern_static_sink_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_static_sink** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator,
        [](const lantern_static_sink_callbacks& c) {
            return c.has_tree != nullptr && c.remove_tree != nullptr && c.begin != nullptr
                && c.append != nullptr && c.end != nullptr;
        },
        out, error);
}

LANTERN_API void lantern_static_sink_free(lantern_static_sink* sink)
{
    unbox(sink);
}

LANTERN_API lantern_status lantern_export_static_library(lantern_library* library, lantern_static_sink* sink,
    const lantern_static_export_options* options, const lantern_allocator* allocator,
    lantern_static_export_summary** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (library == nullptr || sink == nullptr || options == nullptr)
        return usage(error, "library, sink and options are required");
    const lantern_static_export_options given = copy_struct(options);
    if (given.platform_count > 0 && given.platforms == nullptr)
        return usage(error, "platforms is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    const lantern::Allocator memory(resource.get());

    std::vector<std::string_view> platforms;
    platforms.reserve(given.platform_count);
    for (std::size_t i = 0; i < given.platform_count; ++i)
        platforms.push_back(text(given.platforms[i]));

    lantern::StaticExportOptions made;
    made.uid  = text(given.uid);
    made.name = text(given.name);
    if (given.language != nullptr && given.language[0] != '\0')
        made.language = text(given.language);
    made.generated        = text(given.generated);
    made.software_name    = text(given.software_name);
    made.software_version = text(given.software_version);
    made.platforms        = platforms;
    if (given.page_size != 0)
        made.page_size = given.page_size;

    auto done = lantern::export_static_library(library_of(library), *sink, made, memory);
    if (!done)
        return fail(error, done.error());
    *out = box_new<lantern_static_export_summary>(resource.get(), resource.get(), std::move(*done));
    return ok(error);
}

LANTERN_API void lantern_static_export_summary_free(lantern_static_export_summary* summary)
{
    unbox(summary);
}

LANTERN_API size_t lantern_static_export_summary_documents(const lantern_static_export_summary* summary)
{
    return summary == nullptr ? 0 : summary->summary.documents;
}

LANTERN_API size_t lantern_static_export_summary_files(const lantern_static_export_summary* summary)
{
    return summary == nullptr ? 0 : summary->summary.files;
}

LANTERN_API size_t lantern_static_export_summary_indexes(const lantern_static_export_summary* summary)
{
    return summary == nullptr ? 0 : summary->summary.indexes;
}

LANTERN_API size_t lantern_static_export_summary_platform_count(const lantern_static_export_summary* summary)
{
    return summary == nullptr ? 0 : summary->summary.platforms.size();
}

LANTERN_API lantern_str lantern_static_export_summary_platform_at(
    const lantern_static_export_summary* summary, size_t index)
{
    if (summary == nullptr || index >= summary->summary.platforms.size())
        return empty_str();
    return view(summary->summary.platforms[index]);
}

} // extern "C"
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
