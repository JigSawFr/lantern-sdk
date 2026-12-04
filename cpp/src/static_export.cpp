// Writing a static library (SPEC.md § 21): see static_export.hpp.
#include <lantern/static_export.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <tuple>

#include <lantern/caseless.hpp>
#include <lantern/client.hpp>
#include <lantern/json.hpp>
#include <lantern/sha256.hpp>
#include <lantern/static_library.hpp>
#include <lantern/types.hpp>

#include "server_internal.hpp"

namespace lantern
{

namespace
{

constexpr std::size_t file_buffer = std::size_t { 64 } * std::size_t { 1024 };
constexpr std::size_t index_limit
    = std::size_t { 32 } * std::size_t { 1024 } * std::size_t { 1024 }; // § 13: a JSON document
constexpr std::size_t max_segment  = 128;
constexpr std::size_t max_page     = 1000;
constexpr std::string_view v1_root = "v1/";

using StringMap = std::pmr::map<String, String, std::less<>>;

std::span<const std::byte> bytes_of(std::string_view text) noexcept
{
    return { reinterpret_cast<const std::byte*>(text.data()), text.size() };
}

// A name that goes into a path of the library: one segment, nothing a path can mean.
Result<void> segment_ok(std::string_view value, std::string_view what)
{
    if (value.empty() || value.size() > max_segment || value == "." || value == ".."
        || value.find_first_of("/\\") != std::string_view::npos || !is_static_path(value))
    {
        String detail(what);
        detail.append(" is not a name a static library can put in a path");
        return fail(Category::usage, detail);
    }
    return {};
}

String path_of(std::initializer_list<std::string_view> parts)
{
    String out;
    for (const std::string_view part : parts)
        out.append(part);
    return out;
}

bool is_time(std::string_view text) noexcept
{
    // 2026-12-04T10:00:00Z
    constexpr std::string_view shape = "dddd-dd-ddTdd:dd:ddZ";
    if (text.size() != shape.size())
        return false;
    for (std::size_t i = 0; i < shape.size(); ++i)
    {
        const bool digit = text[i] >= '0' && text[i] <= '9';
        if (shape[i] == 'd' ? !digit : text[i] != shape[i])
            return false;
    }
    return true;
}

bool starts_with_fold(std::string_view text, std::string_view prefix) noexcept
{
    return text.size() >= prefix.size() && detail::equal_fold(text.substr(0, prefix.size()), prefix);
}

// An image a static library can point at (L-21.1-2): a path relative to the root as it is; an address of
// elsewhere marked external; one on the server's own origin (a path from /) has no file here.
bool keep_image(Image& image)
{
    if (image.external.value_or(false) || is_static_path(image.url))
        return true;
    if (starts_with_fold(image.url, "http://") || starts_with_fold(image.url, "https://"))
    {
        image.external = true;
        return true;
    }
    return false;
}

void keep_images(std::optional<Image>& icon, std::optional<Image>* banner, Vector<Image>& screenshots)
{
    if (icon && !keep_image(*icon))
        icon.reset();
    if (banner != nullptr && *banner && !keep_image(**banner))
        banner->reset();
    std::erase_if(screenshots, [](Image& image) { return !keep_image(image); });
}

class Exporter
{
  public:
    Exporter(
        Library& library, StaticSink& sink, const StaticExportOptions& options, const Allocator& allocator)
        : library_(library)
        , sink_(sink)
        , options_(options)
        , allocator_(allocator)
        , docs_(allocator)
        , blobs_(allocator)
        , indexes_(allocator)
        , texts_(allocator)
    {
    }

    Result<StaticExportSummary> run();

  private:
    [[nodiscard]] Result<void> check_options() const;
    Result<void> read_previous();
    Result<void> collect();
    Result<void> build_platform(std::string_view platform);
    Result<void> build_cheats();
    Result<String> blob(std::string_view file, const Digest& sha, std::uint64_t size);
    Result<void> chunked(const Digest& sha, std::optional<AppChunks>& chunks);
    Result<String> read_all(FileReader& reader, std::uint64_t size, std::size_t limit);
    void pages(std::string_view family, std::string_view platform, std::string_view member,
        const Vector<String>& items, bool with_total, bool with_unknown);
    [[nodiscard]] String hello() const;
    void abandon()
    {
        const auto ended = sink_.end(false);
        static_cast<void>(ended);
    }
    Result<void> put(std::string_view path, std::string_view bytes);
    Result<void> copy(std::string_view path, const LibraryFile& file, std::uint64_t size, const Digest& sha);
    Result<void> write_all(StaticExportSummary& summary);

    Library& library_;
    StaticSink& sink_;
    const StaticExportOptions& options_;
    Allocator allocator_;

    std::optional<json::Document> previous_;
    bool tree_ = false;
    Vector<App> apps_ { allocator_ };
    Vector<Title> titles_ { allocator_ };
    Vector<Homebrew> entries_ { allocator_ };
    Vector<CheatSet> cheats_ { allocator_ };
    Vector<String> chosen_ { allocator_ };
    StringMap docs_; // path: the document's bytes
    StringMap blobs_; // SHA-256 in hex: the name of the file in the library
    StringMap indexes_; // SHA-256 of the file in hex: its chunk index
    StringMap texts_; // the id of a cheat set: its path
    bool any_cheats_      = false;
    bool offers_titles_   = false;
    bool offers_homebrew_ = false;
};

Result<void> Exporter::check_options() const
{
    if (!is_valid_server_uid(options_.uid))
        return fail(Category::usage, "uid is a UUID of version 4 or 7, in lower case (SPEC.md 4.2)");
    if (options_.name.empty())
        return fail(Category::usage, "a library has a name");
    if (options_.page_size < 1 || options_.page_size > max_page)
        return fail(Category::usage, "page_size is 1 to 1000 (SPEC.md 21.2)");
    if (!is_time(options_.generated))
        return fail(Category::usage, "generated is a UTC time, 2026-12-04T10:00:00Z");
    if (options_.language.empty())
        return fail(Category::usage, "a library has a language");
    return {};
}

// The lantern.json that is there: of a newer schema, nothing is written (§ 3.2); of an earlier export, its
// unknown members are kept; beside a v1/ that no earlier export wrote, nothing is written either.
Result<void> Exporter::read_previous()
{
    auto text = sink_.read_handshake(allocator_);
    if (!text)
        return std::unexpected(text.error());
    auto tree = sink_.has_tree();
    if (!tree)
        return std::unexpected(tree.error());
    tree_ = *tree;
    if (*text)
    {
        auto parsed = json::parse(**text);
        if (parsed && parsed->root().is_object())
        {
            const json::Value* schema = parsed->root().find("schema");
            if (schema != nullptr && schema->is_number())
            {
                const auto number = schema->to_u64();
                if (number && *number > known_schema)
                    return fail(Category::unsupported,
                        "lantern.json is of a newer schema than this library writes: left as it is");
            }
            const json::Value* marker = parsed->root().find("static");
            if (marker != nullptr && marker->is_object())
                previous_.emplace(std::move(*parsed));
        }
    }
    if (tree_ && !previous_)
        return fail(Category::usage,
            "v1/ is not an earlier export's (no static lantern.json beside it): left as it is");
    return {};
}

Result<void> Exporter::collect()
{
    std::set<String, std::less<>> found;
    auto listed = library_.apps(AppsFilter {}, allocator_);
    if (!listed)
        return std::unexpected(listed.error());
    apps_            = std::move(*listed);
    offers_titles_   = library_.offers_titles();
    offers_homebrew_ = library_.offers_homebrew();
    if (offers_titles_)
    {
        auto got = library_.titles(options_.language, allocator_);
        if (!got)
            return std::unexpected(got.error());
        titles_ = std::move(*got);
    }
    if (offers_homebrew_)
    {
        auto got = library_.homebrew(options_.language, allocator_);
        if (!got)
            return std::unexpected(got.error());
        entries_ = std::move(*got);
    }
    if (library_.offers_cheats())
    {
        auto got = library_.cheats(allocator_);
        if (!got)
            return std::unexpected(got.error());
        cheats_ = std::move(*got);
    }
    for (const App& app : apps_)
        found.emplace(app.platform);
    for (const Title& title : titles_)
        found.emplace(title.platform);
    for (const Homebrew& entry : entries_)
        found.emplace(entry.platform);
    for (const CheatSet& set : cheats_)
        found.emplace(set.platform);
    if (options_.platforms.empty())
    {
        for (const String& platform : found)
            chosen_.push_back(platform);
    }
    else
    {
        std::set<String, std::less<>> wanted;
        for (const std::string_view platform : options_.platforms)
            wanted.emplace(platform);
        for (const String& platform : wanted)
            chosen_.push_back(platform);
    }
    for (const String& platform : chosen_)
    {
        if (auto ok = segment_ok(platform, "a platform"); !ok)
            return ok;
    }
    return {};
}

// A file of the library by the SHA-256 the document gives, and the path it will be at.
Result<String> Exporter::blob(std::string_view file, const Digest& sha, std::uint64_t size)
{
    while (file.ends_with('/'))
        file.remove_suffix(1);
    const std::string_view name
        = file.substr(file.find_last_of('/') == std::string_view::npos ? 0 : file.find_last_of('/') + 1);
    auto found = library_.file(name, allocator_);
    if (!found)
        return std::unexpected(found.error());
    if (!*found || !same_digest((*found)->sha256, sha) || (*found)->size != size)
        return fail(Category::usage, "a file of a document is not in the library with its size and SHA-256");
    const auto hex = to_hex(sha);
    blobs_.try_emplace(
        String(std::string_view(hex.data(), hex.size()), allocator_), String(name, allocator_));
    return path_of({ v1_root, "blobs/sha256/", std::string_view(hex.data(), hex.size()) });
}

Result<String> Exporter::read_all(FileReader& reader, std::uint64_t size, std::size_t limit)
{
    if (size > limit)
        return fail(Category::limit, "a chunk index beyond SPEC.md 13's limit of a document");
    String out(allocator_);
    out.resize(static_cast<std::size_t>(size));
    std::size_t have = 0;
    while (have < out.size())
    {
        auto got = reader.read(have, std::as_writable_bytes(std::span(out.data() + have, out.size() - have)));
        if (!got)
            return std::unexpected(got.error());
        if (*got == 0)
            break;
        have += *got;
    }
    if (have != out.size())
        return fail(Category::integrity, "a chunk index shorter than its size");
    return out;
}

// `chunks` made a path of the library (L-21.1-2), with the index it names kept to be written, or dropped when
// the library holds no index for the file (§ 22.1).
Result<void> Exporter::chunked(const Digest& sha, std::optional<AppChunks>& chunks)
{
    if (!chunks)
        return {};
    auto found = library_.chunk_index(sha, allocator_);
    if (!found)
        return std::unexpected(found.error());
    if (!*found || (*found)->reader == nullptr)
    {
        chunks.reset();
        return {};
    }
    auto bytes = read_all(*(*found)->reader, (*found)->size, index_limit);
    if (!bytes)
        return std::unexpected(bytes.error());
    // The bytes whose size and SHA-256 `chunks` gives (§ 22.1)
    if (bytes->size() != chunks->size || !same_digest(Sha256::of(*bytes), chunks->sha256))
        return fail(
            Category::integrity, "a chunk index is not the file its `chunks` gives the size and SHA-256 of");
    const auto hex = to_hex(sha);
    const std::string_view name(hex.data(), hex.size());
    chunks->url = path_of({ v1_root, "chunks/sha256/", name, ".json" });
    indexes_.try_emplace(String(name, allocator_), std::move(*bytes));
    return {};
}

// A listing cut into pages of page_size, their cursors fixed: "<n+1>", null on the last (§ 21.1).
void Exporter::pages(std::string_view family, std::string_view platform, std::string_view member,
    const Vector<String>& items, bool with_total, bool with_unknown)
{
    const std::size_t size  = options_.page_size;
    const std::size_t count = std::max<std::size_t>(1, (items.size() + size - 1) / size);
    for (std::size_t n = 1; n <= count; ++n)
    {
        String doc(allocator_);
        json::Writer w(doc);
        w.begin_object();
        w.key("schema");
        w.number(known_schema);
        w.key(member);
        w.begin_array();
        for (std::size_t i = (n - 1) * size; i < std::min(items.size(), n * size); ++i)
            w.raw(items[i]);
        w.end_array();
        if (with_total)
        {
            w.key("total");
            w.number(static_cast<std::uint64_t>(items.size()));
        }
        if (with_unknown)
        {
            w.key("unknown");
            w.begin_array();
            w.end_array();
        }
        w.key("next");
        if (n < count)
            w.string(std::to_string(n + 1));
        else
            w.null();
        w.end_object();
        const std::string number = std::to_string(n);
        docs_.insert_or_assign(
            path_of({ v1_root, family, "/", platform, "/pages/", number, ".json" }), std::move(doc));
    }
}

template <class T> struct Keyed
{
    String key;
    std::string_view id;
    const T* item;
};

// The items of `platform` by name as § 2.3 compares names, then by id as bytes (§ 6.2, § 8.5).
template <class T, class Name, class Id>
Vector<const T*> by_name(
    const Vector<T>& all, std::string_view platform, const Allocator& allocator, Name name, Id id)
{
    Vector<Keyed<T>> keyed(allocator);
    for (const T& item : all)
    {
        if (item.platform == platform)
            keyed.push_back({ caseless(name(item), allocator), id(item), &item });
    }
    std::ranges::sort(keyed,
        [](const Keyed<T>& a, const Keyed<T>& b) { return a.key != b.key ? a.key < b.key : a.id < b.id; });
    Vector<const T*> out(allocator);
    out.reserve(keyed.size());
    for (const Keyed<T>& k : keyed)
        out.push_back(k.item);
    return out;
}

Result<void> Exporter::build_platform(std::string_view platform)
{
    // The apps
    Vector<String> items(allocator_);
    for (const App* app : by_name(
             apps_, platform, allocator_, [](const App& a) -> std::string_view { return a.name; },
             [](const App& a) -> std::string_view { return a.id; }))
    {
        App doc(*app, allocator_);
        auto path = blob(app->file, app->sha256, app->size);
        if (!path)
            return std::unexpected(path.error());
        doc.file = std::move(*path);
        if (auto ok = chunked(app->sha256, doc.chunks); !ok)
            return ok;
        String text(allocator_);
        json::Writer w(text);
        detail::write_app_json(w, doc);
        items.push_back(std::move(text));
    }
    pages("apps", platform, "items", items, true, false);

    // The titles: a document of its own, and the page's item
    items.clear();
    for (const Title* title : by_name(
             titles_, platform, allocator_, [](const Title& t) -> std::string_view { return t.name; },
             [](const Title& t) -> std::string_view { return t.title_id; }))
    {
        if (auto ok = segment_ok(title->title_id, "a title_id"); !ok)
            return ok;
        Title doc(*title, allocator_);
        keep_images(doc.icon, &doc.banner, doc.screenshots);
        String object(allocator_);
        json::Writer w(object);
        w.begin_object();
        detail::write_title_document_members(w, doc);
        w.end_object();
        // The same members, with the schema in front
        String file(allocator_);
        file.append("{\"schema\":1,").append(std::string_view(object).substr(1));
        docs_.insert_or_assign(
            path_of({ v1_root, "titles/", platform, "/", doc.title_id, ".json" }), std::move(file));
        items.push_back(std::move(object));
    }
    pages("titles", platform, "titles", items, false, true);

    // The homebrew: the entry with its manifests, the page's item without
    items.clear();
    for (const Homebrew* entry : by_name(
             entries_, platform, allocator_, [](const Homebrew& e) -> std::string_view { return e.name; },
             [](const Homebrew& e) -> std::string_view { return e.id; }))
    {
        if (auto ok = segment_ok(entry->id, "a homebrew id"); !ok)
            return ok;
        Homebrew doc(*entry, allocator_);
        keep_images(doc.icon, nullptr, doc.screenshots);
        const auto package_file = [&](Package& package) -> Result<void>
        {
            auto path = blob(package.file, package.sha256, package.size);
            if (!path)
                return std::unexpected(path.error());
            package.file = std::move(*path);
            return chunked(package.sha256, package.chunks);
        };
        if (auto ok = package_file(doc.package); !ok)
            return ok;
        for (Package& extra : doc.packages)
        {
            if (auto ok = package_file(extra); !ok)
                return ok;
        }
        String full(allocator_);
        {
            json::Writer w(full);
            w.begin_object();
            w.key("schema");
            w.number(known_schema);
            detail::write_homebrew_document_members(w, doc, true);
            w.end_object();
        }
        docs_.insert_or_assign(
            path_of({ v1_root, "homebrew/", platform, "/", doc.id, ".json" }), std::move(full));
        String listed(allocator_);
        {
            json::Writer w(listed);
            w.begin_object();
            detail::write_homebrew_document_members(w, doc, false);
            w.end_object();
        }
        items.push_back(std::move(listed));
    }
    pages("homebrew", platform, "items", items, true, false);
    return {};
}

// The cheat sets, a document per title (§ 21.1) and a text per set.
Result<void> Exporter::build_cheats()
{
    Vector<const CheatSet*> mine(allocator_);
    for (const CheatSet& set : cheats_)
    {
        if (std::ranges::contains(chosen_, std::string_view(set.platform)))
            mine.push_back(&set);
    }
    struct Order
    {
        const CheatSet* set;
        String source;
    };
    Vector<Order> sorted(allocator_);
    for (const CheatSet* set : mine)
        sorted.push_back({ set, caseless(set->source, allocator_) });
    std::ranges::sort(sorted,
        [](const Order& a, const Order& b)
        {
            return std::tie(a.set->platform, a.set->title_id, a.set->build_id, a.source, a.set->id)
                < std::tie(b.set->platform, b.set->title_id, b.set->build_id, b.source, b.set->id);
        });
    std::size_t i = 0;
    while (i < sorted.size())
    {
        const CheatSet& first = *sorted[i].set;
        if (auto ok = segment_ok(first.title_id, "a title_id"); !ok)
            return ok;
        String doc(allocator_);
        json::Writer w(doc);
        w.begin_object();
        w.key("schema");
        w.number(known_schema);
        w.key("cheats");
        w.begin_array();
        for (; i < sorted.size() && sorted[i].set->platform == first.platform
             && sorted[i].set->title_id == first.title_id;
             ++i)
        {
            const CheatSet& set = *sorted[i].set;
            if (auto ok = segment_ok(set.id, "a cheat set id"); !ok)
                return ok;
            auto text = library_.cheat_file(set.id, allocator_);
            if (!text)
                return std::unexpected(text.error());
            if (!*text || !same_digest((*text)->sha256, set.sha256) || (*text)->size != set.size)
                return fail(
                    Category::usage, "a cheat set has no text of its size and SHA-256 in the library");
            texts_.insert_or_assign(
                String(set.id, allocator_), path_of({ v1_root, "cheats/", set.id, ".txt" }));
            w.begin_object();
            detail::write_cheat_document_members(w, set);
            w.end_object();
            any_cheats_ = true;
        }
        w.end_array();
        w.end_object();
        docs_.insert_or_assign(
            path_of({ v1_root, "cheats/", first.platform, "/", first.title_id, ".json" }), std::move(doc));
    }
    return {};
}

// lantern.json (§ 21.2): anonymous, the families a static library can answer, no more.
String Exporter::hello() const
{
    String out(allocator_);
    json::Writer w(out);
    w.begin_object();
    // What an earlier export's lantern.json held that this does not know, kept as it was
    if (previous_)
    {
        constexpr std::array<std::string_view, 15> known { "schema", "uid", "name", "software", "base",
            "versions", "platforms", "motd", "account", "features", "limits", "language", "auth", "peers",
            "static" };
        for (const json::Member& member : previous_->root().members())
        {
            if (!std::ranges::contains(known, member.key))
            {
                w.key(member.key);
                w.value(member.value);
            }
        }
    }
    w.key("schema");
    w.number(known_schema);
    w.key("uid");
    w.string(options_.uid);
    w.key("name");
    w.string(options_.name);
    if (!options_.software_name.empty())
    {
        w.key("software");
        w.begin_object();
        w.key("name");
        w.string(options_.software_name);
        w.key("version");
        w.string(options_.software_version);
        w.end_object();
    }
    w.key("base");
    w.string(".");
    w.key("versions");
    w.begin_array();
    w.number(std::uint64_t { 1 });
    w.end_array();
    w.key("platforms");
    w.begin_array();
    for (const String& platform : chosen_)
        w.string(platform);
    w.end_array();
    w.key("language");
    w.string(options_.language);
    w.key("account");
    w.begin_object();
    w.key("state");
    w.string("anonymous");
    w.key("scopes");
    w.begin_array();
    w.string("library");
    if (any_cheats_)
        w.string("cheats");
    w.end_array();
    w.end_object();
    w.key("features");
    w.begin_object();
    const auto family = [&](std::string_view name, bool offered)
    {
        w.key(name);
        w.number(offered ? known_schema : std::uint64_t { 0 });
    };
    family("library", true);
    family("titles", offers_titles_);
    family("changes", false);
    family("sections", false);
    family("homebrew", offers_homebrew_);
    family("saves", false);
    family("cheats", any_cheats_);
    family("requests", false);
    family("pairing", false);
    family("signatures", false);
    family("admin", false);
    family("events", false);
    family("peers", false);
    family("sync", false);
    family("encrypted_saves", false);
    family("deltas", !indexes_.empty());
    w.end_object();
    w.key("limits");
    w.begin_object();
    w.key("page_size");
    w.number(static_cast<std::uint64_t>(options_.page_size));
    w.end_object();
    w.key("static");
    w.begin_object();
    w.key("generated");
    w.string(options_.generated);
    w.key("page_size");
    w.number(static_cast<std::uint64_t>(options_.page_size));
    w.end_object();
    w.end_object();
    return out;
}

Result<void> Exporter::put(std::string_view path, std::string_view bytes)
{
    if (auto ok = sink_.begin(path); !ok)
        return ok;
    if (auto ok = sink_.append(bytes_of(bytes)); !ok)
    {
        abandon();
        return ok;
    }
    return sink_.end(true);
}

// A file of the library copied as it is, and checked again once copied, as a reader will (§ 6.6).
Result<void> Exporter::copy(
    std::string_view path, const LibraryFile& file, std::uint64_t size, const Digest& sha)
{
    if (file.reader == nullptr)
        return fail(Category::usage, "a file of the library has no reader");
    if (auto ok = sink_.begin(path); !ok)
        return ok;
    std::array<std::byte, file_buffer> buffer {};
    Sha256 hash;
    std::uint64_t offset = 0;
    while (offset < size)
    {
        const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), size - offset));
        auto got        = file.reader->read(offset, std::span(buffer.data(), want));
        if (!got || *got == 0)
        {
            abandon();
            return got ? fail(Category::integrity, "a file of the library is shorter than its size")
                       : std::unexpected(got.error());
        }
        hash.update(std::span<const std::byte>(buffer.data(), *got));
        if (auto ok = sink_.append(std::span<const std::byte>(buffer.data(), *got)); !ok)
        {
            abandon();
            return ok;
        }
        offset += *got;
    }
    if (!same_digest(hash.finish(), sha))
    {
        abandon();
        return fail(Category::integrity, "a file of the library is not the file of its SHA-256 once copied");
    }
    return sink_.end(true);
}

// v1/ whole, then lantern.json last, so that a reader never sees a handshake without its pages.
Result<void> Exporter::write_all(StaticExportSummary& summary)
{
    if (tree_)
    {
        if (auto ok = sink_.remove_tree(); !ok)
            return ok;
    }
    for (const auto& [path, bytes] : docs_)
    {
        if (auto ok = put(path, bytes); !ok)
            return ok;
    }
    for (const auto& [hex, bytes] : indexes_)
    {
        if (auto ok = put(path_of({ v1_root, "chunks/sha256/", hex, ".json" }), bytes); !ok)
            return ok;
    }
    for (const auto& [hex, name] : blobs_)
    {
        auto file = library_.file(name, allocator_);
        if (!file)
            return std::unexpected(file.error());
        const auto sha = digest_from_hex(hex);
        if (!*file || !sha)
            return fail(Category::usage, "a file of the library is gone");
        if (auto ok = copy(path_of({ v1_root, "blobs/sha256/", hex }), **file, (*file)->size, *sha); !ok)
            return ok;
    }
    for (const auto& [id, path] : texts_)
    {
        auto file = library_.cheat_file(id, allocator_);
        if (!file)
            return std::unexpected(file.error());
        if (!*file)
            return fail(Category::usage, "a cheat set's text is gone");
        if (auto ok = copy(path, **file, (*file)->size, (*file)->sha256); !ok)
            return ok;
    }
    if (auto ok = put("lantern.json", hello()); !ok)
        return ok;
    summary.documents = docs_.size() + 1;
    summary.files     = blobs_.size() + texts_.size();
    summary.indexes   = indexes_.size();
    return {};
}

Result<StaticExportSummary> Exporter::run()
{
    if (auto ok = check_options(); !ok)
        return std::unexpected(ok.error());
    if (auto ok = read_previous(); !ok)
        return std::unexpected(ok.error());
    if (auto ok = collect(); !ok)
        return std::unexpected(ok.error());
    for (const String& platform : chosen_)
    {
        if (auto ok = build_platform(platform); !ok)
            return std::unexpected(ok.error());
    }
    if (auto ok = build_cheats(); !ok)
        return std::unexpected(ok.error());
    StaticExportSummary summary(allocator_);
    if (auto ok = write_all(summary); !ok)
        return std::unexpected(ok.error());
    summary.platforms = chosen_;
    return summary;
}

} // namespace

Result<StaticExportSummary> export_static_library(
    Library& library, StaticSink& sink, const StaticExportOptions& options, const Allocator& allocator)
{
    Exporter exporter(library, sink, options, allocator);
    return exporter.run();
}

} // namespace lantern
