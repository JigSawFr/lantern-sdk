// The server: the C++ server core (cpp/src/server.cpp) behind the app's
// library callbacks, and its answers as objects the app's HTTP server reads.
#include "callbacks.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/accounts.hpp>
#include <lantern/hkdf.hpp>
#include <lantern/homebrew.hpp>
#include <lantern/server.hpp>
#include <lantern/sha256.hpp>

using namespace lantern_c;

namespace
{

constexpr std::string_view default_base = "/api/lantern";
constexpr std::size_t max_requires      = 8;
constexpr std::size_t max_includes      = 16;
constexpr std::size_t max_mirrors       = 8;

lantern::String terminated(std::string_view value, Resource* resource)
{
    return lantern::String(value, lantern::Allocator(resource));
}

lantern_str str(const lantern::String& value) noexcept
{
    return view(value);
}

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// A name in the path of <base>/v1/files/<name>, as a client writes it
// without any escape.
bool is_file_name(std::string_view name) noexcept
{
    return !name.empty() && name.size() <= 200 && std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
            || c == '_' || c == '-' || c == '~';
    });
}

// The other addresses of a file's bytes (§ 19.2), 8 at most
bool copy_mirrors(const char* const* from, std::size_t count, lantern::Vector<lantern::Mirror>& out)
{
    if (count > max_mirrors || (count > 0 && from == nullptr))
        return false;
    for (std::size_t i = 0; i < count; ++i)
    {
        if (text(from[i]).empty())
            return false;
        out.emplace_back();
        out.back().url.assign(text(from[i]));
    }
    return true;
}

// The `chunks` of a file (§ 22.1): its index is at <base>/v1/chunks/sha256/<the file's SHA-256>
void copy_chunks(bool has, std::uint64_t size, const std::uint8_t* index_sha256, const lantern::Digest& file,
    std::string_view base, const lantern::Allocator& allocator, std::optional<lantern::AppChunks>& out)
{
    if (!has)
        return;
    lantern::AppChunks chunks(allocator);
    const auto hex = lantern::to_hex(file);
    chunks.url.assign(base);
    chunks.url.append("/v1/chunks/sha256/");
    chunks.url.append(hex.data(), hex.size());
    chunks.size   = size;
    chunks.sha256 = digest_of(index_sha256);
    out           = std::move(chunks);
}

// An image of the app's, or nothing when its url is missing.
bool copy_image(const lantern_image_entry* from, const lantern::Allocator& allocator, lantern::Image& out)
{
    const lantern_image_entry given = copy_struct(from);
    if (text(given.url).empty())
        return false;
    out.url.assign(text(given.url));
    if (given.has_width)
        out.width = given.width;
    if (given.has_height)
        out.height = given.height;
    if (given.has_sha256)
        out.sha256 = digest_of(given.sha256);
    if (given.has_external)
        out.external = given.external;
    (void)allocator;
    return true;
}

// A list of texts, each copied; false when the array is missing
bool copy_texts(const char* const* from, std::size_t count, lantern::Vector<lantern::String>& out)
{
    if (count > 0 && from == nullptr)
        return false;
    for (std::size_t i = 0; i < count; ++i)
        out.emplace_back(text(from[i]));
    return true;
}

bool copy_signature(
    const lantern_signature_entry* from, const lantern::Allocator& allocator, lantern::Signature& out)
{
    const lantern_signature_entry& given = *from;
    if (text(given.public_key).empty() || text(given.value).empty())
        return false;
    (void)allocator;
    out.alg.assign(text(given.alg).empty() ? std::string_view("ed25519") : text(given.alg));
    out.public_key.assign(text(given.public_key));
    out.value.assign(text(given.value));
    return true;
}

// A package of a homebrew, or nothing when § 8.2 refuses what it is given
bool copy_package(const lantern_package_entry* from, const lantern_package_extra* extra,
    std::string_view base, const lantern::Allocator& allocator, lantern::Package& out)
{
    const lantern_package_entry given = copy_struct(from);
    if (!is_file_name(text(given.file_name)) || text(given.format).empty()
        || (given.manifest_count > 0 && given.manifest == nullptr))
        return false;
    out.format.assign(text(given.format));
    out.file.assign(base);
    out.file.append("/v1/files/");
    out.file.append(text(given.file_name));
    out.size   = given.size;
    out.sha256 = digest_of(given.sha256);
    out.path.assign(text(given.path));
    for (std::size_t i = 0; i < given.manifest_count; ++i)
    {
        const lantern_manifest_item& item = given.manifest[i];
        if (text(item.path).empty())
            return false;
        out.manifest.emplace_back();
        out.manifest.back().path.assign(text(item.path));
        out.manifest.back().size   = item.size;
        out.manifest.back().sha256 = digest_of(item.sha256);
    }
    if (!copy_texts(given.arch, given.arch_count, out.arch))
        return false;
    if (given.has_manifest_sha256)
        out.manifest_sha256 = digest_of(given.manifest_sha256);
    else if (!out.manifest.empty())
        out.manifest_sha256 = lantern::manifest_digest(out.manifest);
    else if (!out.path.empty())
    {
        // A single file: its manifest is itself (§ 8.2)
        lantern::ManifestEntry single(allocator);
        single.path         = out.path;
        single.size         = out.size;
        single.sha256       = out.sha256;
        out.manifest_sha256 = lantern::manifest_digest(std::span(&single, 1));
    }
    if (given.signature != nullptr)
    {
        lantern::Signature signature(allocator);
        if (!copy_signature(given.signature, allocator, signature))
            return false;
        out.signature = std::move(signature);
    }
    if (given.has_signer_sha256)
        out.signer_sha256 = digest_of(given.signer_sha256);
    if (given.has_installed_size)
        out.installed_size = given.installed_size;
    if (extra != nullptr)
    {
        if (!copy_mirrors(extra->mirrors, extra->mirror_count, out.mirrors))
            return false;
        copy_chunks(extra->has_chunks, extra->chunks_size, extra->chunks_sha256, out.sha256, base, allocator,
            out.chunks);
    }
    return true;
}

bool copy_port(const lantern_port_entry* from, const lantern::Allocator& allocator, lantern::Port& out)
{
    const lantern_port_entry& given = *from;
    if ((given.store_count > 0 && given.stores == nullptr)
        || (given.requires_data_count > 0 && given.requires_data == nullptr))
        return false;
    out.original.name.assign(text(given.original_name));
    if (given.has_original_year)
        out.original.year = given.original_year;
    out.original.developer.assign(text(given.original_developer));
    for (std::size_t i = 0; i < given.store_count; ++i)
    {
        out.original.stores.emplace_back();
        out.original.stores.back().store.assign(text(given.stores[i].store));
        out.original.stores.back().id.assign(text(given.stores[i].id));
        out.original.stores.back().url.assign(text(given.stores[i].url));
    }
    if (!text(given.original_title_id).empty())
    {
        lantern::PortOriginalTitle title(allocator);
        title.platform.assign(text(given.original_title_platform));
        title.title_id.assign(text(given.original_title_id));
        out.original.title = std::move(title);
    }
    out.engine.name.assign(text(given.engine_name));
    out.engine.version.assign(text(given.engine_version));
    out.engine.source.assign(text(given.engine_source));
    out.engine.license.assign(text(given.engine_license));
    out.data_root.assign(text(given.data_root));
    out.assets.assign(text(given.assets));
    for (std::size_t i = 0; i < given.requires_data_count; ++i)
    {
        const lantern_required_data_entry& data = given.requires_data[i];
        if (data.accept_count > 0 && data.accept == nullptr)
            return false;
        lantern::RequiredData need(allocator);
        need.path.assign(text(data.path));
        if (data.has_size)
            need.size = data.size;
        for (std::size_t j = 0; j < data.accept_count; ++j)
        {
            lantern::AcceptedVersion accepted(allocator);
            if (data.accept[j].has_sha256)
                accepted.sha256 = digest_of(data.accept[j].sha256);
            accepted.sha1.assign(text(data.accept[j].sha1));
            accepted.md5.assign(text(data.accept[j].md5));
            accepted.label.assign(text(data.accept[j].label));
            need.accept.push_back(std::move(accepted));
        }
        need.hint.assign(text(data.hint));
        if (data.has_optional)
            need.optional = data.optional;
        out.requires_data.push_back(std::move(need));
    }
    return true;
}

} // namespace

// What a library's callbacks put into: each copies at once.
struct lantern_platform_sink
{
    lantern::Vector<lantern::String>* out = nullptr;
};

struct lantern_app_sink
{
    lantern::Vector<lantern::App>* out = nullptr;
    std::string_view base;
};

struct lantern_title_sink
{
    lantern::Vector<lantern::Title>* out = nullptr;
};

struct lantern_section_sink
{
    lantern::Vector<lantern::Section>* out = nullptr;
};

struct lantern_homebrew_sink
{
    lantern::Vector<lantern::Homebrew>* out = nullptr;
    std::string_view base;
};

struct lantern_cheat_sink
{
    lantern::Vector<lantern::CheatSet>* out = nullptr;
};

struct lantern_journal_position_sink
{
    lantern::JournalPosition* out = nullptr;
};

struct lantern_app_changes_sink
{
    lantern::AppChanges* out = nullptr;
    std::string_view base;
};

struct lantern_title_changes_sink
{
    lantern::TitleDelta* out = nullptr;
};

namespace
{

// A file's bytes, read through the app's callback.
class CallbackFileReader final : public lantern::FileReader,
                                 public CallbackHolder<lantern_file_reader_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<std::size_t> read(
        std::uint64_t offset, std::span<std::byte> buffer) override
    {
        if (buffer.empty())
            return std::size_t { 0 };
        std::size_t got             = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().read(callbacks().user, offset,
            reinterpret_cast<std::uint8_t*>(buffer.data()), buffer.size(), &got, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's file reader failed"));
        if (got > buffer.size())
            return std::unexpected(lantern::Error::make(
                lantern::Category::storage, "the library's file reader gave more bytes than asked"));
        return got;
    }
};

} // namespace

// Whom the library tells its changes to: the server's observer, set while the server lives.
struct lantern_library_observer
{
    lantern::LibraryObserver* target = nullptr;
    Resource* memory                 = nullptr; // the library's, which the observer's changes are copied in
};

// What a server serves: the app's callbacks.
// The library's interface is not a pure one (the families it offers default to none), and the holder is the
// callbacks' own: as the other objects of callbacks.hpp, it is both
// NOLINTNEXTLINE(misc-multiple-inheritance)
struct lantern_library final : lantern::Library, lantern::Journal, CallbackHolder<lantern_library_callbacks>
{
    lantern_library(Resource* memory, const lantern_library_callbacks& given)
        : CallbackHolder(memory, given)
        , base(lantern::Allocator(memory))
    {
    }

    // The server's routes' prefix, set when a server is made of the library
    lantern::String base;
    bool attached = false;
    lantern_library_observer observer;

    // The server asks to be told of the changes (§ 18.2), or, with null, no more: the app's callback gets
    // the observer to call back, or null.
    void observe(lantern::LibraryObserver* target) override
    {
        observer.target = target;
        observer.memory = resource();
        if (callbacks().observe != nullptr)
            callbacks().observe(callbacks().user, target == nullptr ? nullptr : &observer);
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::String>> platforms(
        const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::String> out(allocator);
        lantern_platform_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().platforms(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's platforms failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::App>> apps(
        const lantern::AppsFilter& filter, const lantern::Allocator& allocator) override
    {
        const lantern::String platform = terminated(filter.platform, resource());
        const lantern::String type     = terminated(filter.type, resource());
        const lantern::String format   = terminated(filter.format, resource());
        const lantern::String title_id = terminated(filter.title_id, resource());
        const lantern::String q        = terminated(filter.q, resource());
        lantern_apps_filter given {};
        given.struct_size = sizeof(given);
        given.platform    = str(platform);
        given.type        = str(type);
        given.format      = str(format);
        given.title_id    = str(title_id);
        given.q           = str(q);
        lantern::Vector<lantern::App> out(allocator);
        lantern_app_sink sink { &out, base };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().apps(callbacks().user, &given, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's apps failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> file(
        std::string_view name, const lantern::Allocator& /*allocator*/) override
    {
        const lantern::String given = terminated(name, resource());
        std::optional<lantern::LibraryFile> out;
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().file(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's file failed"));
        return out;
    }

    [[nodiscard]] bool offers_titles() override { return callbacks().titles != nullptr; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Title>> titles(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Title> out(allocator);
        if (callbacks().titles == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_title_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().titles(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's titles failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> media(
        std::string_view name, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (callbacks().media == nullptr)
            return out;
        const lantern::String given = terminated(name, resource());
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().media(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's media failed"));
        return out;
    }

    [[nodiscard]] bool offers_sections() override { return callbacks().sections != nullptr; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Section>> sections(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Section> out(allocator);
        if (callbacks().sections == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_section_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().sections(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's sections failed"));
        return out;
    }

    [[nodiscard]] bool offers_homebrew() override { return callbacks().homebrew != nullptr; }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::Homebrew>> homebrew(
        std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::Homebrew> out(allocator);
        if (callbacks().homebrew == nullptr)
            return out;
        const lantern::String given = terminated(languages, resource());
        lantern_homebrew_sink sink { &out, base };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().homebrew(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's homebrew failed"));
        return out;
    }

    [[nodiscard]] bool offers_cheats() override
    {
        return callbacks().cheats != nullptr && callbacks().cheat_file != nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::Vector<lantern::CheatSet>> cheats(
        const lantern::Allocator& allocator) override
    {
        lantern::Vector<lantern::CheatSet> out(allocator);
        if (!offers_cheats())
            return out;
        lantern_cheat_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().cheats(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(
                from_callback(status, &error, lantern::Category::storage, "the library's cheat sets failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> cheat_file(
        std::string_view id, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (!offers_cheats())
            return out;
        const lantern::String given = terminated(id, resource());
        lantern_file_sink sink { &out, resource() };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().cheat_file(callbacks().user, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set text failed"));
        return out;
    }

    [[nodiscard]] bool writes_cheats() override
    {
        return offers_cheats() && callbacks().write_cheat != nullptr && callbacks().delete_cheat != nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::CheatSet> write_cheat(const lantern::CheatWrite& set,
        std::string_view replacing, const lantern::Allocator& allocator) override
    {
        if (!writes_cheats())
            return lantern::fail(lantern::Category::unsupported, "this library takes no cheat set");
        // Every lantern_str the app gets is NUL-terminated: copied for the call
        const lantern::String platform = terminated(set.platform, resource());
        const lantern::String title_id = terminated(set.title_id, resource());
        const lantern::String build_id = terminated(set.build_id, resource());
        const lantern::String source   = terminated(set.source, resource());
        const lantern::String note     = terminated(set.note, resource());
        const lantern::String body     = terminated(set.text, resource());
        const lantern::String given    = terminated(replacing, resource());
        lantern_cheat_write write {};
        write.struct_size = sizeof(write);
        write.platform    = platform.c_str();
        write.title_id    = title_id.c_str();
        write.build_id    = build_id.c_str();
        write.source      = source.c_str();
        write.note        = note.c_str();
        write.text        = body.c_str();
        lantern::Vector<lantern::CheatSet> made(allocator);
        lantern_cheat_sink sink { &made };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().write_cheat(callbacks().user, &write, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set write failed"));
        if (made.size() != 1)
            return lantern::fail(
                lantern::Category::storage, "the library's cheat set write did not give the set it kept");
        return std::move(made.front());
    }

    [[nodiscard]] lantern::Result<bool> delete_cheat(std::string_view id) override
    {
        if (!writes_cheats())
            return lantern::fail(lantern::Category::unsupported, "this library takes no cheat set");
        const lantern::String given = terminated(id, resource());
        bool found                  = false;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().delete_cheat(callbacks().user, str(given), &found, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's cheat set delete failed"));
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> chunk_index(
        const lantern::Digest& file_sha256, const lantern::Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        if (callbacks().chunk_index == nullptr)
            return out;
        lantern_file_sink sink { &out, resource() };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().chunk_index(callbacks().user, file_sha256.data(), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's chunk index failed"));
        return out;
    }

    // The journal is the library itself, answering through the app's callbacks
    [[nodiscard]] lantern::Journal* journal() override
    {
        return callbacks().journal_position != nullptr && callbacks().app_changes != nullptr
                && callbacks().title_changes != nullptr
            ? this
            : nullptr;
    }

    [[nodiscard]] lantern::Result<lantern::JournalPosition> position(
        const lantern::Allocator& allocator) override
    {
        lantern::JournalPosition out(allocator);
        lantern_journal_position_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().journal_position(callbacks().user, &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's journal position failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::AppChanges> app_changes(
        std::uint64_t after, std::string_view platform, const lantern::Allocator& allocator) override
    {
        lantern::AppChanges out(allocator);
        const lantern::String given = terminated(platform, resource());
        lantern_app_changes_sink sink { &out, base };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().app_changes(callbacks().user, after, str(given), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's app changes failed"));
        return out;
    }

    [[nodiscard]] lantern::Result<lantern::TitleDelta> title_changes(std::uint64_t after,
        std::string_view platform, std::string_view languages, const lantern::Allocator& allocator) override
    {
        lantern::TitleDelta out(allocator);
        const lantern::String given_platform  = terminated(platform, resource());
        const lantern::String given_languages = terminated(languages, resource());
        lantern_title_changes_sink sink { &out };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().title_changes(
            callbacks().user, after, str(given_platform), str(given_languages), &sink, &error);
        if (status != LANTERN_OK)
            return std::unexpected(from_callback(
                status, &error, lantern::Category::storage, "the library's title changes failed"));
        return out;
    }
};

lantern::Library& lantern_c::library_of(lantern_library* library) noexcept
{
    return *library;
}

// A server, and what it was made of: borrowed, held for as long as it lives.
struct lantern_server
{
    ResourceRef resource;
    lantern::Server server;

    lantern_server(Resource* memory, lantern::Server&& made)
        : resource(memory)
        , server(std::move(made))
    {
    }
};

// An answer: the C++ server core's, read by the HTTP server.
struct lantern_server_response
{
    ResourceRef resource;
    lantern::ServerResponse response;
    // What a stream's last step said
    lantern::String chunk;

    lantern_server_response(Resource* memory, lantern::ServerResponse&& made)
        : resource(memory)
        , response(std::move(made))
        , chunk(lantern::Allocator(memory))
    {
    }
};

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_platform_sink_add(lantern_platform_sink* sink, const char* platform)
{
    if (sink == nullptr || platform == nullptr || platform[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->emplace_back(std::string_view(platform));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_app_sink_add(lantern_app_sink* sink, const lantern_app_entry* app)
{
    if (sink == nullptr || app == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_app_entry given = copy_struct(app);
    const std::string_view id     = text(given.id);
    if (id.empty() || text(given.platform).empty() || !is_file_name(text(given.file_name))
        || given.requires_count > max_requires || given.include_count > max_includes
        || (given.requires_count > 0 && given.requires_ == nullptr)
        || (given.include_count > 0 && given.includes == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::App out(allocator);
    out.id.assign(id);
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.app_id.assign(text(given.app_id));
    out.type.assign(text(given.type));
    out.version_code = given.version_code;
    out.version_name.assign(text(given.version_name));
    out.name.assign(text(given.name));
    out.size = given.size;
    out.format.assign(text(given.format));
    for (std::size_t i = 0; i < given.requires_count; ++i)
        out.requires_.emplace_back(text(given.requires_[i]));
    for (std::size_t i = 0; i < given.include_count; ++i)
    {
        out.includes.emplace_back();
        out.includes.back().app_id       = text(given.includes[i].app_id);
        out.includes.back().version_code = given.includes[i].version_code;
    }
    out.sha256 = digest_of(given.sha256);
    out.added.assign(text(given.added));
    out.file.assign(sink->base);
    out.file.append("/v1/files/");
    out.file.append(text(given.file_name));
    if (given.has_installed_size)
        out.installed_size = given.installed_size;
    if (!copy_mirrors(given.mirrors, given.mirror_count, out.mirrors))
        return LANTERN_ERROR_USAGE;
    copy_chunks(given.has_chunks, given.chunks_size, given.chunks_sha256, out.sha256, sink->base, allocator,
        out.chunks);
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_sink_add(lantern_title_sink* sink, const lantern_title_entry* title)
{
    if (sink == nullptr || title == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_title_entry given = copy_struct(title);
    if (text(given.platform).empty() || text(given.title_id).empty() || text(given.name).empty()
        || (given.genre_count > 0 && given.genres == nullptr)
        || (given.tag_count > 0 && given.tags == nullptr)
        || (given.rating_count > 0 && given.ratings == nullptr)
        || (given.language_count > 0 && given.languages == nullptr)
        || (given.screenshot_count > 0 && given.screenshots == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::Title out(allocator);
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.language.assign(text(given.language));
    out.name.assign(text(given.name));
    out.publisher.assign(text(given.publisher));
    out.developer.assign(text(given.developer));
    out.release.assign(text(given.release));
    out.updated.assign(text(given.updated));
    for (std::size_t i = 0; i < given.genre_count; ++i)
        out.genres.emplace_back(text(given.genres[i]));
    for (std::size_t i = 0; i < given.tag_count; ++i)
        out.tags.emplace_back(text(given.tags[i]));
    if (given.has_players)
    {
        lantern::TitlePlayers players;
        if (given.has_players_min)
            players.min = given.players_min;
        if (given.has_players_max)
            players.max = given.players_max;
        if (given.has_players_online)
            players.online = given.players_online;
        if (given.has_players_online_max)
            players.online_max = given.players_online_max;
        out.players = players;
    }
    for (std::size_t i = 0; i < given.rating_count; ++i)
    {
        out.ratings.emplace_back();
        out.ratings.back().system.assign(text(given.ratings[i].system));
        out.ratings.back().rating.assign(text(given.ratings[i].rating));
    }
    for (std::size_t i = 0; i < given.language_count; ++i)
        out.languages.emplace_back(text(given.languages[i]));
    out.summary.assign(text(given.summary));
    out.description.assign(text(given.description));
    if (given.icon != nullptr)
    {
        lantern::Image icon(allocator);
        if (!copy_image(given.icon, allocator, icon))
            return LANTERN_ERROR_USAGE;
        out.icon = std::move(icon);
    }
    if (given.banner != nullptr)
    {
        lantern::Image banner(allocator);
        if (!copy_image(given.banner, allocator, banner))
            return LANTERN_ERROR_USAGE;
        out.banner = std::move(banner);
    }
    for (std::size_t i = 0; i < given.screenshot_count; ++i)
    {
        lantern::Image shot(allocator);
        if (!copy_image(&given.screenshots[i], allocator, shot))
            return LANTERN_ERROR_USAGE;
        out.screenshots.push_back(std::move(shot));
    }
    if (given.video_url != nullptr && given.video_url[0] != '\0')
    {
        lantern::TitleVideo video(allocator);
        video.url.assign(given.video_url);
        video.external = given.video_external;
        out.video      = std::move(video);
    }
    out.atlas.assign(text(given.atlas));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_cheat_sink_add(lantern_cheat_sink* sink, const lantern_cheat_entry* set)
{
    if (sink == nullptr || set == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_cheat_entry given = copy_struct(set);
    if (text(given.id).empty() || text(given.platform).empty() || text(given.title_id).empty()
        || text(given.source).empty() || text(given.updated).empty())
        return LANTERN_ERROR_USAGE;
    lantern::CheatSet out(sink->out->get_allocator());
    out.id.assign(text(given.id));
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.build_id.assign(text(given.build_id));
    out.source.assign(text(given.source));
    out.note.assign(text(given.note));
    out.updated.assign(text(given.updated));
    out.size   = given.size;
    out.sha256 = digest_of(given.sha256);
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_homebrew_sink_add(
    lantern_homebrew_sink* sink, const lantern_homebrew_entry* entry)
{
    if (sink == nullptr || entry == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_homebrew_entry given = copy_struct(entry);
    if (text(given.id).empty() || text(given.platform).empty() || text(given.name).empty()
        || text(given.version).empty() || text(given.updated).empty() || given.package == nullptr
        || (given.package_count > 0 && given.packages == nullptr)
        || (given.screenshot_count > 0 && given.screenshots == nullptr)
        || (given.rating_count > 0 && given.ratings == nullptr)
        || (given.requires_min_count > 0 && given.requires_min == nullptr)
        || (given.requires_homebrew_count > 0 && given.requires_homebrew == nullptr))
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator = sink->out->get_allocator();
    lantern::Homebrew out(allocator);
    out.id.assign(text(given.id));
    out.system_id.assign(text(given.system_id));
    out.platform.assign(text(given.platform));
    out.kind.assign(text(given.kind).empty() ? std::string_view("app") : text(given.kind));
    out.name.assign(text(given.name));
    out.author.assign(text(given.author));
    if (!copy_texts(given.genres, given.genre_count, out.genres)
        || !copy_texts(given.tags, given.tag_count, out.tags))
        return LANTERN_ERROR_USAGE;
    out.version.assign(text(given.version));
    out.build = given.build;
    out.license.assign(text(given.license));
    out.assets_license.assign(text(given.assets_license));
    out.source.assign(text(given.source));
    out.language.assign(text(given.language));
    out.summary.assign(text(given.summary));
    out.description.assign(text(given.description));
    if (given.icon != nullptr)
    {
        lantern::Image icon(allocator);
        if (!copy_image(given.icon, allocator, icon))
            return LANTERN_ERROR_USAGE;
        out.icon = std::move(icon);
    }
    for (std::size_t i = 0; i < given.screenshot_count; ++i)
    {
        lantern::Image shot(allocator);
        if (!copy_image(&given.screenshots[i], allocator, shot))
            return LANTERN_ERROR_USAGE;
        out.screenshots.push_back(std::move(shot));
    }
    if (!text(given.requires_text).empty() || given.requires_min_count > 0 || given.requires_gpu_count > 0
        || given.requires_homebrew_count > 0)
    {
        lantern::Requires needs(allocator);
        needs.text.assign(text(given.requires_text));
        if (given.requires_min_count > 0)
        {
            lantern::RequiresMin minimum(allocator);
            for (std::size_t i = 0; i < given.requires_min_count; ++i)
            {
                if (text(given.requires_min[i].key).empty())
                    return LANTERN_ERROR_USAGE;
                minimum.members.emplace_back(lantern::String(text(given.requires_min[i].key), allocator),
                    lantern::String(text(given.requires_min[i].value), allocator));
            }
            needs.min = std::move(minimum);
        }
        if (!copy_texts(given.requires_gpu, given.requires_gpu_count, needs.gpu))
            return LANTERN_ERROR_USAGE;
        for (std::size_t i = 0; i < given.requires_homebrew_count; ++i)
        {
            if (text(given.requires_homebrew[i].id).empty())
                return LANTERN_ERROR_USAGE;
            needs.homebrew.emplace_back();
            needs.homebrew.back().id.assign(text(given.requires_homebrew[i].id));
            needs.homebrew.back().min_build = given.requires_homebrew[i].min_build;
        }
        out.requires_ = std::move(needs);
    }
    out.updated.assign(text(given.updated));
    if (!copy_package(given.package, given.package_extra, sink->base, allocator, out.package))
        return LANTERN_ERROR_USAGE;
    for (std::size_t i = 0; i < given.package_count; ++i)
    {
        lantern::Package other(allocator);
        if (!copy_package(&given.packages[i],
                given.packages_extra != nullptr ? &given.packages_extra[i] : nullptr, sink->base, allocator,
                other))
            return LANTERN_ERROR_USAGE;
        out.packages.push_back(std::move(other));
    }
    if (given.signature != nullptr)
    {
        lantern::Signature signature(allocator);
        if (!copy_signature(given.signature, allocator, signature))
            return LANTERN_ERROR_USAGE;
        out.signature = std::move(signature);
    }
    if (given.port != nullptr)
    {
        lantern::Port port(allocator);
        if (!copy_port(given.port, allocator, port))
            return LANTERN_ERROR_USAGE;
        out.port = std::move(port);
    }
    out.atlas.assign(text(given.atlas));
    for (std::size_t i = 0; i < given.rating_count; ++i)
    {
        out.ratings.emplace_back();
        out.ratings.back().system.assign(text(given.ratings[i].system));
        out.ratings.back().rating.assign(text(given.ratings[i].rating));
    }
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_section_sink_add(
    lantern_section_sink* sink, const lantern_section_entry* section)
{
    if (sink == nullptr || section == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_section_entry given = copy_struct(section);
    if (text(given.id).empty() || (given.app_count > 0 && given.apps == nullptr))
        return LANTERN_ERROR_USAGE;
    lantern::Section out(sink->out->get_allocator());
    out.id.assign(text(given.id));
    out.title.assign(text(given.title));
    for (std::size_t i = 0; i < given.app_count; ++i)
        out.apps.emplace_back(text(given.apps[i]));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_journal_position_set(
    lantern_journal_position_sink* sink, const char* epoch, std::uint64_t position, std::uint64_t oldest)
{
    if (sink == nullptr || epoch == nullptr || epoch[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->epoch.assign(epoch);
    sink->out->position = position;
    sink->out->oldest   = oldest;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_app_changes_sink_added(
    lantern_app_changes_sink* sink, const lantern_app_entry* app)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    lantern_app_sink added { &sink->out->added, sink->base };
    return lantern_app_sink_add(&added, app);
}

LANTERN_API lantern_status lantern_app_changes_sink_removed(lantern_app_changes_sink* sink, const char* id)
{
    if (sink == nullptr || id == nullptr || id[0] == '\0')
        return LANTERN_ERROR_USAGE;
    sink->out->removed.emplace_back(std::string_view(id));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_changes_sink_added(
    lantern_title_changes_sink* sink, const lantern_title_entry* title)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    lantern_title_sink added { &sink->out->titles };
    return lantern_title_sink_add(&added, title);
}

LANTERN_API lantern_status lantern_title_changes_sink_removed(
    lantern_title_changes_sink* sink, const char* platform, const char* title_id)
{
    if (sink == nullptr || text(platform).empty() || text(title_id).empty())
        return LANTERN_ERROR_USAGE;
    lantern::RemovedTitle removed(sink->out->removed.get_allocator());
    removed.platform.assign(text(platform));
    removed.title_id.assign(text(title_id));
    sink->out->removed.push_back(std::move(removed));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_title_changes_sink_more(
    lantern_title_changes_sink* sink, std::uint64_t through)
{
    if (sink == nullptr)
        return LANTERN_ERROR_USAGE;
    sink->out->more    = true;
    sink->out->through = through;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_file_sink_set(
    lantern_file_sink* sink, const lantern_file_info* info, const lantern_file_reader_callbacks* reader)
{
    if (sink == nullptr || info == nullptr || reader == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_file_info given                = copy_struct(info);
    const lantern_file_reader_callbacks callback = copy_struct(reader);
    if (callback.read == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern::Allocator allocator(sink->resource);
    lantern::LibraryFile file(allocator);
    file.size   = given.size;
    file.sha256 = digest_of(given.sha256);
    if (given.content_type != nullptr && given.content_type[0] != '\0')
        file.content_type.assign(given.content_type);
    // From here the reader is the server's: its `release` is called once it is dropped
    file.reader = std::allocate_shared<CallbackFileReader>(
        std::pmr::polymorphic_allocator<CallbackFileReader>(sink->resource), sink->resource, callback);
    sink->out->emplace(std::move(file));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_library_create(const lantern_library_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_library** out, lantern_error* error)
{
    return make_callbacks(
        callbacks, allocator,
        [](const lantern_library_callbacks& c) {
            return c.platforms != nullptr && c.apps != nullptr && c.file != nullptr;
        },
        out, error);
}

LANTERN_API void lantern_library_free(lantern_library* library)
{
    unbox(library);
}

LANTERN_API lantern_status lantern_server_create(const lantern_server_options* options,
    lantern_library* library, lantern_random* random, lantern_clock* clock,
    const lantern_allocator* allocator, lantern_server** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (options == nullptr || library == nullptr || random == nullptr || clock == nullptr)
        return usage(error, "options, library, random and clock are required");
    const lantern_server_options given = copy_struct(options);
    if (given.cors_origin_count > 0 && given.cors_origins == nullptr)
        return usage(error, "cors_origins is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");

    std::string_view base = given.base != nullptr && given.base[0] != '\0' ? text(given.base) : default_base;
    while (base.size() > 1 && base.ends_with('/'))
        base.remove_suffix(1);
    // A library hands out paths under one base: it serves one server
    if (library->attached && library->base != base)
        return usage(error, "the library already serves a server of another base");

    lantern::Vector<std::string_view> origins { lantern::Allocator(resource.get()) };
    origins.reserve(given.cors_origin_count);
    for (std::size_t i = 0; i < given.cors_origin_count; ++i)
        origins.push_back(text(given.cors_origins[i]));

    lantern::ServerOptions made;
    made.uid          = text(given.uid);
    made.name         = text(given.name);
    made.base         = base;
    made.cors_origins = origins;
    if (given.scheme != nullptr && given.scheme[0] != '\0')
        made.scheme = text(given.scheme);
    made.hsts = given.hsts;
    if (given.hsts_max_age != 0)
        made.hsts_max_age = given.hsts_max_age;
    made.compression = !given.no_compression;
    if (given.compression_min != 0)
        made.compression_min = given.compression_min;
    if (given.page_limit != 0)
        made.page_limit = given.page_limit;
    if (given.default_page_size != 0)
        made.default_page_size = given.default_page_size;
    if (given.cursor_lifetime != 0)
        made.cursor_lifetime = given.cursor_lifetime;
    made.software_name    = text(given.software_name);
    made.software_version = text(given.software_version);
    made.motd             = text(given.motd);

    // Tokens, pairing and signatures: the app's store, borrowed
    if (given.accounts == nullptr && (given.require_auth || given.bound_only))
        return usage(error, "require_auth and bound_only need accounts");
    if (given.accounts != nullptr)
    {
        made.accounts     = given.accounts->impl;
        made.require_auth = given.require_auth;
        made.bound_only   = given.bound_only;
        made.admin        = !given.no_admin;
        if (given.skew != 0)
            made.skew = given.skew;
        if (given.nonce_limit != 0)
            made.nonce_limit = given.nonce_limit;
        if (given.verify != nullptr && given.verify[0] != '\0')
            made.verify = text(given.verify);
        if (given.spki != nullptr)
            made.spki = digest_of(given.spki);
        made.token_lifetime = given.token_lifetime;
        if (given.pairing_interval != 0)
            made.pairing_interval = given.pairing_interval;
        if (given.pairing_expires != 0)
            made.pairing_expires = given.pairing_expires;
        if (given.pairing_requests != 0)
            made.pairing_requests = given.pairing_requests;
        if (given.pairing_window != 0)
            made.pairing_window = given.pairing_window;
        if (given.invitation_attempts != 0)
            made.invitation_attempts = given.invitation_attempts;
        if (given.invitation_window != 0)
            made.invitation_window = given.invitation_window;
    }

    // Requests for games (§ 11): the app's store, borrowed
    if (given.requests != nullptr && given.accounts == nullptr)
        return usage(error, "requests need accounts");
    if (given.requests != nullptr)
    {
        made.requests        = given.requests->impl;
        made.settle_requests = !given.no_settle_requests;
    }

    // Save backups (§ 9): the app's store, borrowed
    if (given.saves != nullptr && given.accounts == nullptr)
        return usage(error, "saves need accounts");
    if (given.saves != nullptr)
        made.saves = given.saves->impl;
    if (given.save_body != 0)
        made.save_limits.body = given.save_body;
    if (given.save_size != 0)
        made.save_limits.size = given.save_size;
    if (given.save_chunk != 0)
        made.save_limits.chunk = given.save_chunk;
    if (given.saves_kept != 0)
        made.save_limits.kept = given.saves_kept;
    if (given.upload_hours != 0)
        made.save_limits.upload_hours = given.upload_hours;
    made.encrypted_saves = !given.no_encrypted_saves;

    // Sync (§ 20): the app's store, borrowed
    if (given.sync != nullptr && given.accounts == nullptr)
        return usage(error, "sync needs accounts");
    if (given.sync != nullptr)
        made.sync = given.sync->impl;

    // Differential updates (§ 22) and peers (§ 19.3)
    made.deltas = given.deltas;
    if (given.grant_seed != nullptr)
    {
        std::array<std::uint8_t, 32> seed {};
        std::memcpy(seed.data(), given.grant_seed, seed.size());
        made.grant_seed = seed;
        lantern::secure_wipe(seed);
    }
    if (given.grant_lifetime != 0)
        made.grant_lifetime = given.grant_lifetime;

    // Events (§ 18): the app's HTTP server steps the streams and holds the long polls
    made.events = given.events;
    if (given.heartbeat != 0)
        made.heartbeat = given.heartbeat;
    if (given.event_streams != 0)
        made.event_streams = given.event_streams;
    if (given.wait_limit != 0)
        made.wait_limit = given.wait_limit;
    if (given.events_kept != 0)
        made.events_kept = given.events_kept;
    if (given.stream_lifetime != 0)
        made.stream_lifetime = given.stream_lifetime;

    const lantern::Allocator memory(resource.get());
    library->base.assign(base);
    auto server = lantern::Server::create(*library, made, *random, *clock, memory);
    if (!server)
        return fail(error, server.error());
    library->attached = true;
    *out              = box_new<lantern_server>(resource.get(), resource.get(), std::move(*server));
    return ok(error);
}

LANTERN_API void lantern_server_free(lantern_server* server)
{
    unbox(server);
}

LANTERN_API lantern_str lantern_server_base(const lantern_server* server)
{
    if (server == nullptr)
        return empty_str();
    const std::string_view base = server->server.base();
    return { base.data(), base.size() };
}

LANTERN_API lantern_status lantern_server_settle_requests(
    const lantern_server* server, size_t* settled, lantern_error* error)
{
    if (settled != nullptr)
        *settled = 0;
    if (server == nullptr)
        return usage(error, "server is NULL");
    auto done = server->server.settle_requests();
    if (!done)
        return fail(error, done.error());
    if (settled != nullptr)
        *settled = *done;
    return ok(error);
}

namespace
{

// The changes the app tells, as the server core reads them (the ratings of each kept in `ratings`, which
// must not move: it is reserved), handed to `deliver`.
template <class Deliver>
void deliver_changes(
    Resource* memory, const lantern_library_change* changes, std::size_t count, Deliver deliver)
{
    if (changes == nullptr || count == 0)
        return;
    const lantern::Allocator allocator(memory);
    const auto view_of = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    lantern::Vector<lantern::Vector<lantern::Rating>> ratings(allocator);
    ratings.reserve(count);
    lantern::Vector<lantern::LibraryChange> out(allocator);
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        const lantern_library_change given = copy_struct(&changes[i]);
        lantern::LibraryChange change;
        change.family   = view_of(given.family);
        change.platform = view_of(given.platform);
        change.title_id = view_of(given.title_id);
        if (given.rating_count > 0 && given.ratings != nullptr)
        {
            ratings.emplace_back();
            for (std::size_t r = 0; r < given.rating_count; ++r)
            {
                ratings.back().emplace_back();
                ratings.back().back().system.assign(text(given.ratings[r].system));
                ratings.back().back().rating.assign(text(given.ratings[r].rating));
            }
            change.ratings = &ratings.back();
        }
        out.push_back(change);
    }
    deliver(std::span<const lantern::LibraryChange>(out.data(), out.size()));
}

} // namespace

LANTERN_API void lantern_library_observer_changed(
    lantern_library_observer* observer, const lantern_library_change* changes, size_t count)
{
    if (observer == nullptr || observer->target == nullptr)
        return;
    deliver_changes(observer->memory, changes, count,
        [&](std::span<const lantern::LibraryChange> list) { observer->target->library_changed(list); });
}

LANTERN_API void lantern_server_library_changed(
    const lantern_server* server, const lantern_library_change* changes, size_t count)
{
    if (server == nullptr)
        return;
    deliver_changes(server->resource.get(), changes, count,
        [&](std::span<const lantern::LibraryChange> list) { server->server.library_changed(list); });
}

LANTERN_API void lantern_server_shutdown(const lantern_server* server)
{
    if (server != nullptr)
        server->server.shutdown();
}

LANTERN_API uint64_t lantern_server_event_mark(const lantern_server* server)
{
    return server == nullptr ? 0 : server->server.event_mark();
}

LANTERN_API lantern_status lantern_server_handle(const lantern_server* server,
    const lantern_server_request* request, lantern_server_response** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || request == nullptr)
        return usage(error, "server and request are required");
    const lantern_server_request given = copy_struct(request);
    const auto view_of                 = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    if (given.header_count > 0 && given.headers == nullptr)
        return usage(error, "headers is NULL");
    if (given.body_size > 0 && given.body == nullptr)
        return usage(error, "body is NULL");

    Resource* memory                   = server->resource.get();
    const lantern::Allocator allocator = lantern::Allocator(memory);
    const std::string_view method      = view_of(given.method);
    const std::string_view target      = view_of(given.target);
    if (method.empty())
        return usage(error, "method is empty");

    lantern::Vector<lantern::Header> headers(allocator);
    headers.reserve(given.header_count);
    for (std::size_t i = 0; i < given.header_count; ++i)
        headers.push_back({ view_of(given.headers[i].name), view_of(given.headers[i].value) });

    lantern::ServerResponse response(allocator);
    auto parsed = lantern::parse_target(target, allocator);
    if (!parsed)
    {
        response = lantern::problem_response(400, lantern::Code::bad_request,
            "The request target is not a path this server can read.", allocator);
    }
    else
    {
        lantern::Vector<lantern::QueryParam> query(allocator);
        query.reserve(parsed->query.size());
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        lantern::ServerRequest handed;
        handed.method  = method;
        handed.path    = parsed->path;
        handed.query   = query;
        handed.headers = headers;
        handed.body
            = std::span<const std::byte>(reinterpret_cast<const std::byte*>(given.body), given.body_size);
        handed.scheme    = view_of(given.scheme);
        handed.target    = target;
        handed.remote    = view_of(given.remote);
        handed.resumed   = given.resumed;
        handed.waited_ms = given.waited_ms;
        response         = server->server.handle(handed);
    }
    *out = box_new<lantern_server_response>(memory, memory, std::move(response));
    return ok(error);
}

LANTERN_API void lantern_server_response_free(lantern_server_response* response)
{
    unbox(response);
}

LANTERN_API uint16_t lantern_server_response_status(const lantern_server_response* response)
{
    return response == nullptr ? uint16_t { 0 } : response->response.status;
}

LANTERN_API size_t lantern_server_response_header_count(const lantern_server_response* response)
{
    return response == nullptr ? 0 : response->response.headers.entries().size();
}

LANTERN_API lantern_header lantern_server_response_header(
    const lantern_server_response* response, size_t index)
{
    if (response == nullptr || index >= response->response.headers.entries().size())
        return { empty_str(), empty_str() };
    const auto& entry = response->response.headers.entries()[index];
    return { view(entry.first), view(entry.second) };
}

LANTERN_API lantern_str lantern_server_response_body(const lantern_server_response* response)
{
    return response == nullptr ? empty_str() : view(response->response.body);
}

LANTERN_API bool lantern_server_response_file(const lantern_server_response* response, uint64_t* length)
{
    if (response == nullptr || !response->response.file)
        return false;
    if (length != nullptr)
        *length = response->response.file->length;
    return true;
}

LANTERN_API lantern_status lantern_server_response_read_file(lantern_server_response* response,
    uint64_t position, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    if (read == nullptr)
        return usage(error, "read is NULL");
    *read = 0;
    if (response == nullptr || (out == nullptr && size > 0))
        return usage(error, "response and out are required");
    if (!response->response.file)
        return usage(error, "the answer has no file");
    const lantern::ServerFile& file = *response->response.file;
    if (position >= file.length || size == 0)
        return ok(error);
    const std::size_t wanted
        = static_cast<std::size_t>(std::min<std::uint64_t>(size, file.length - position));
    auto got = file.reader->read(
        file.offset + position, std::span<std::byte>(reinterpret_cast<std::byte*>(out), wanted));
    if (!got)
        return fail(error, got.error());
    *read = *got;
    return ok(error);
}

LANTERN_API bool lantern_server_response_hold(
    const lantern_server_response* response, uint32_t* ms, uint64_t* mark)
{
    if (response == nullptr || response->response.hold_ms == 0)
        return false;
    if (ms != nullptr)
        *ms = response->response.hold_ms;
    if (mark != nullptr)
        *mark = response->response.hold_mark;
    return true;
}

LANTERN_API bool lantern_server_response_is_stream(const lantern_server_response* response)
{
    return response != nullptr && response->response.stream != nullptr;
}

LANTERN_API bool lantern_server_response_step(
    lantern_server_response* response, uint64_t now_ms, lantern_str* out, lantern_error* error)
{
    if (out != nullptr)
        *out = empty_str();
    if (response == nullptr || response->response.stream == nullptr)
    {
        usage(error, "the response is no stream");
        return false;
    }
    response->chunk.clear();
    const bool more = response->response.stream->step(now_ms, response->chunk);
    if (out != nullptr)
        *out = str(response->chunk);
    ok(error);
    return more;
}

LANTERN_API const char* lantern_server_status_text(uint16_t status)
{
    // The core's phrases are static text, NUL-terminated
    return lantern::status_text(status).data();
}
LANTERN_API lantern_status lantern_server_waiting_pairing(
    const lantern_server* server, lantern_str code, lantern_waiting_pairing** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (server == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server and code are required");
    Resource* memory = server->resource.get();
    auto found       = server->server.waiting_pairing(
        std::string_view(code.data == nullptr ? "" : code.data, code.size), lantern::Allocator(memory));
    if (!found)
        return fail(error, found.error());
    if (!*found)
    {
        ok(error);
        return LANTERN_ABSENT;
    }
    *out = box_new<lantern_waiting_pairing>(memory, std::move(**found));
    return ok(error);
}

LANTERN_API void lantern_waiting_pairing_free(lantern_waiting_pairing* pairing)
{
    unbox(pairing);
}

LANTERN_API lantern_str lantern_waiting_pairing_get_code(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? empty_str() : view(pairing->pairing.code);
}

LANTERN_API lantern_str lantern_waiting_pairing_get_device(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? empty_str() : view(pairing->pairing.device);
}

LANTERN_API size_t lantern_waiting_pairing_get_scope_count(const lantern_waiting_pairing* pairing)
{
    return pairing == nullptr ? 0 : pairing->pairing.scopes.size();
}

LANTERN_API lantern_str lantern_waiting_pairing_get_scope_at(
    const lantern_waiting_pairing* pairing, size_t index)
{
    if (pairing == nullptr || index >= pairing->pairing.scopes.size())
        return empty_str();
    return view(pairing->pairing.scopes[index]);
}

LANTERN_API bool lantern_waiting_pairing_get_bound(const lantern_waiting_pairing* pairing)
{
    return pairing != nullptr && pairing->pairing.key.has_value();
}

LANTERN_API lantern_status lantern_server_approve_pairing(const lantern_server* server, lantern_str code,
    lantern_str account, const char* const* scopes, size_t scope_count, const lantern_allocator* allocator,
    lantern_strings** granted, lantern_error* error)
{
    if (granted != nullptr)
        *granted = nullptr;
    if (server == nullptr || (code.size > 0 && code.data == nullptr)
        || (account.size > 0 && account.data == nullptr) || (scope_count > 0 && scopes == nullptr))
        return usage(error, "server, code and account are required");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    lantern::Vector<std::string_view> wanted { lantern::Allocator(resource.get()) };
    wanted.reserve(scope_count);
    for (std::size_t i = 0; i < scope_count; ++i)
    {
        if (scopes[i] == nullptr)
            return usage(error, "a scope is NULL");
        wanted.emplace_back(scopes[i]);
    }
    const auto as_view = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    auto done = server->server.approve_pairing(
        as_view(code), as_view(account), wanted, lantern::Allocator(resource.get()));
    if (!done)
        return fail(error, done.error());
    if (!*done)
    {
        ok(error);
        return LANTERN_ABSENT;
    }
    if (granted != nullptr)
        *granted = reinterpret_cast<lantern_strings*>(
            box_new<lantern::Vector<lantern::String>>(resource.get(), std::move(**done)));
    return ok(error);
}

LANTERN_API lantern_status lantern_server_refuse_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error)
{
    if (server == nullptr || (code.size > 0 && code.data == nullptr))
        return usage(error, "server and code are required");
    auto done
        = server->server.refuse_pairing(std::string_view(code.data == nullptr ? "" : code.data, code.size));
    if (!done)
        return fail(error, done.error());
    ok(error);
    return *done ? LANTERN_OK : LANTERN_ABSENT;
}
// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
