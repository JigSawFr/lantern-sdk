// Writing a static library (include/lantern/static_export.hpp; SPEC.md § 21): a MemoryLibrary written into
// memory and read back with StaticLibrary, the order of its pages (names as § 2.3 compares them), the pages
// and their cursors, what an earlier export leaves, what a newer schema or a stranger's v1/ forbids, a file
// that does not check, the images a static library can point at. The conformance suite reads a whole export
// of the demo's library (ctest: static_export).
#include <doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

constexpr std::string_view uid       = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::string_view generated = "2026-12-04T10:00:00Z";

// A folder in memory: a file exists once it has ended.
class FolderSink final : public StaticSink
{
  public:
    std::map<std::string, std::string> files;
    std::vector<std::string> kept_out; // files thrown away

    Result<std::optional<String>> read_handshake(const Allocator& allocator) override
    {
        const auto found = files.find("lantern.json");
        if (found == files.end())
            return std::optional<String> {};
        return std::optional<String>(String(found->second, allocator));
    }
    Result<bool> has_tree() override
    {
        return std::ranges::any_of(files, [](const auto& file) { return file.first.starts_with("v1/"); });
    }
    Result<void> remove_tree() override
    {
        std::erase_if(files, [](const auto& file) { return file.first.starts_with("v1/"); });
        return {};
    }
    Result<void> begin(std::string_view path) override
    {
        current_ = std::string(path);
        pending_.clear();
        return {};
    }
    Result<void> append(std::span<const std::byte> bytes) override
    {
        pending_.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return {};
    }
    Result<void> end(bool keep) override
    {
        if (keep)
            files[current_] = pending_;
        else
            kept_out.push_back(current_);
        return {};
    }

  private:
    std::string current_;
    std::string pending_;
};

// What a StaticLibrary reads: the files of a FolderSink.
class MemoryFiles final : public StaticFiles
{
  public:
    explicit MemoryFiles(const std::map<std::string, std::string>& files)
        : files_(&files)
    {
    }
    Result<void> read(std::string_view path, std::uint64_t offset, DownloadSink& sink) override
    {
        const auto found = files_->find(std::string(path));
        if (found == files_->end())
            return std::unexpected(Error::from_status(404));
        const std::string_view rest
            = std::string_view(found->second).substr(static_cast<std::size_t>(offset));
        return sink.write(std::as_bytes(std::span(rest.data(), rest.size())));
    }

  private:
    const std::map<std::string, std::string>* files_;
};

std::vector<std::byte> bytes_of(std::string_view text)
{
    const auto bytes = std::as_bytes(std::span(text.data(), text.size()));
    return { bytes.begin(), bytes.end() };
}

AppDraft draft_of(std::string_view id, std::string_view name, std::string_view platform = "switch")
{
    AppDraft draft;
    draft.platform     = platform;
    draft.title_id     = id;
    draft.app_id       = id;
    draft.type         = "base";
    draft.version_code = 0;
    draft.name         = name;
    draft.format       = "nsp";
    return draft;
}

StaticExportOptions options_for(std::size_t page_size = 100)
{
    StaticExportOptions options;
    options.uid       = uid;
    options.name      = "Test shelf";
    options.generated = generated;
    options.page_size = page_size;
    return options;
}

// Four apps whose order depends on how names are compared.
void fill(MemoryLibrary& library)
{
    REQUIRE(library.add_app(draft_of("0100AA0000010000", "Zebra Run"), bytes_of("zebra")));
    REQUIRE(library.add_app(draft_of("0100AA0000020000",
                                "\xC3\x89"
                                "clair Quest"),
        bytes_of("eclair with accent")));
    REQUIRE(library.add_app(draft_of("0100AA0000030000", "eclair Quest"), bytes_of("eclair")));
    REQUIRE(library.add_app(draft_of("0100AA0000040000", "apple Orchard"), bytes_of("apple")));
    AppDraft mobile     = draft_of("org.example.mobile", "Mobile", "android");
    mobile.format       = "apk";
    mobile.version_code = 3;
    REQUIRE(library.add_app(mobile, bytes_of("android app")));
}

std::vector<std::string> names_of(StaticLibrary& shelf, std::string_view platform)
{
    std::vector<std::string> names;
    std::string cursor;
    do
    {
        const auto page = shelf.apps(platform, cursor);
        REQUIRE(page);
        REQUIRE(*page);
        for (const App& app : (*page)->items)
            names.emplace_back(app.name);
        cursor.assign((*page)->next);
    } while (!cursor.empty());
    return names;
}

} // namespace

TEST_CASE("static export: the apps are written, sorted by name as § 2.3 compares names, and read back")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    FolderSink sink;
    const auto done = export_static_library(library, sink, options_for());
    REQUIRE(done);
    CHECK(done->documents == 1 + 2 * 3); // lantern.json, a page of apps, titles and homebrew per platform
    CHECK(done->files == 5);
    CHECK(done->platforms.size() == 2);

    MemoryFiles files(sink.files);
    auto shelf = StaticLibrary::open(files);
    REQUIRE(shelf);
    REQUIRE(*shelf);
    CHECK((*shelf)->handshake().uid == uid);
    CHECK((*shelf)->handshake().name == "Test shelf");
    CHECK((*shelf)->handshake().base == ".");
    REQUIRE((*shelf)->handshake().static_);
    CHECK((*shelf)->handshake().static_->generated == generated);
    CHECK((*shelf)->handshake().static_->page_size == 100);
    CHECK((*shelf)->handshake().features.library == 1);
    CHECK((*shelf)->handshake().features.titles == 0);
    CHECK((*shelf)->handshake().features.sync == 0);
    CHECK((*shelf)->handshake().features.deltas == 0);
    // apple, eclair, then É as e and a mark, then zebra: a sort that folds ASCII only would put É last
    CHECK(names_of(**shelf, "switch")
        == std::vector<std::string> { "apple Orchard", "eclair Quest",
            "\xC3\x89"
            "clair Quest",
            "Zebra Run" });
    CHECK(names_of(**shelf, "android") == std::vector<std::string> { "Mobile" });

    // Every file is the library's, by its SHA-256, and checked once read
    const auto page = (*shelf)->apps("switch");
    REQUIRE(page);
    REQUIRE(*page);
    for (const App& app : (*page)->items)
    {
        CHECK(app.file.starts_with("v1/blobs/sha256/"));
        const auto found = sink.files.find(std::string(app.file));
        REQUIRE(found != sink.files.end());
        CHECK(found->second.size() == app.size);
        const auto digest = Sha256::of(std::string_view(found->second));
        CHECK(same_digest(digest, app.sha256));
    }
}

TEST_CASE("static export: pages of the size asked, their cursors fixed")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    FolderSink sink;
    REQUIRE(export_static_library(library, sink, options_for(2)));
    CHECK(sink.files.contains("v1/apps/switch/pages/1.json"));
    CHECK(sink.files.contains("v1/apps/switch/pages/2.json"));
    CHECK_FALSE(sink.files.contains("v1/apps/switch/pages/3.json"));
    CHECK(sink.files["v1/apps/switch/pages/1.json"].ends_with(R"(],"total":4,"next":"2"})"));
    CHECK(sink.files["v1/apps/switch/pages/2.json"].ends_with(R"(],"total":4,"next":null})"));
    MemoryFiles files(sink.files);
    auto shelf = StaticLibrary::open(files);
    REQUIRE(shelf);
    REQUIRE(*shelf);
    CHECK(names_of(**shelf, "switch").size() == 4);
}

TEST_CASE("static export: a platform with nothing has one empty page")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    FolderSink sink;
    const std::array<std::string_view, 2> platforms { "switch", "linux" };
    auto options      = options_for();
    options.platforms = platforms;
    REQUIRE(export_static_library(library, sink, options));
    CHECK(sink.files["v1/apps/linux/pages/1.json"] == R"({"schema":1,"items":[],"total":0,"next":null})");
    CHECK_FALSE(sink.files.contains("v1/apps/android/pages/1.json"));
    CHECK(sink.files["lantern.json"].find(R"("platforms":["linux","switch"])") != std::string::npos);
}

TEST_CASE("static export: the same library gives the same files, and an export replaces an earlier one")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    FolderSink sink;
    REQUIRE(export_static_library(library, sink, options_for()));
    const auto first = sink.files;
    // A file of the folder that is not the library's stays; a stale file of v1/ goes
    sink.files["README.txt"]    = "mine";
    sink.files["v1/stale.json"] = "{}";
    REQUIRE(export_static_library(library, sink, options_for()));
    CHECK(sink.files["README.txt"] == "mine");
    CHECK_FALSE(sink.files.contains("v1/stale.json"));
    sink.files.erase("README.txt");
    CHECK(sink.files == first);
}

TEST_CASE("static export: the members an earlier lantern.json had that this does not know are kept")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    FolderSink sink;
    REQUIRE(export_static_library(library, sink, options_for()));
    std::string& hello = sink.files["lantern.json"];
    hello.insert(1, R"("x_later":{"a":[1,2]},)");
    REQUIRE(export_static_library(library, sink, options_for()));
    CHECK(sink.files["lantern.json"].starts_with(R"({"x_later":{"a":[1,2]},"schema":1,)"));
}

TEST_CASE("static export: nothing is written over a newer schema, nor beside a v1/ that is not an export's")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    {
        FolderSink sink;
        sink.files["lantern.json"] = R"({"schema":2,"static":{},"x":1})";
        const auto done            = export_static_library(library, sink, options_for());
        REQUIRE_FALSE(done);
        CHECK(done.error().category() == Category::unsupported);
        CHECK(sink.files.size() == 1);
        CHECK(sink.files["lantern.json"] == R"({"schema":2,"static":{},"x":1})");
    }
    {
        FolderSink sink;
        sink.files["v1/mine.json"] = "{}";
        const auto done            = export_static_library(library, sink, options_for());
        REQUIRE_FALSE(done);
        CHECK(done.error().category() == Category::usage);
        CHECK(sink.files.size() == 1);
    }
    {
        // A lantern.json that is a server's, not a static library's: the same
        FolderSink sink;
        sink.files["lantern.json"] = R"({"schema":1,"uid":"x"})";
        sink.files["v1/mine.json"] = "{}";
        REQUIRE_FALSE(export_static_library(library, sink, options_for()));
        CHECK(sink.files.size() == 2);
    }
}

TEST_CASE("static export: the options the protocol does not allow")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    const auto refused = [&](auto change)
    {
        FolderSink sink;
        auto options = options_for();
        change(options);
        const auto done = export_static_library(library, sink, options);
        CHECK_FALSE(done);
        CHECK(sink.files.empty());
    };
    refused([](StaticExportOptions& o) { o.uid = "not-a-uuid"; });
    refused([](StaticExportOptions& o) { o.uid = "3D5C7E1A-0B2F-4C6D-9E8A-1F2B3C4D5E6F"; });
    refused([](StaticExportOptions& o) { o.name = ""; });
    refused([](StaticExportOptions& o) { o.page_size = 0; });
    refused([](StaticExportOptions& o) { o.page_size = 1001; });
    refused([](StaticExportOptions& o) { o.generated = "yesterday"; });
    refused([](StaticExportOptions& o) { o.generated = "2026-12-04 10:00:00"; });
    const std::array<std::string_view, 1> bad { "../switch" };
    refused([&](StaticExportOptions& o) { o.platforms = bad; });
}

namespace
{

// A library whose file is not the one its listing says: it gives other bytes of the same size.
class Corrupt final : public Library
{
  public:
    explicit Corrupt(MemoryLibrary& inner)
        : inner_(&inner)
    {
    }
    Result<Vector<String>> platforms(const Allocator& allocator) override
    {
        return inner_->platforms(allocator);
    }
    Result<Vector<App>> apps(const AppsFilter& filter, const Allocator& allocator) override
    {
        return inner_->apps(filter, allocator);
    }
    Result<std::optional<LibraryFile>> file(std::string_view name, const Allocator& allocator) override
    {
        auto found = inner_->file(name, allocator);
        if (found && *found && corrupt)
        {
            std::string wrong(static_cast<std::size_t>((*found)->size), 'X');
            const auto bytes = std::as_bytes(std::span(wrong.data(), wrong.size()));
            (*found)->reader = std::make_shared<MemoryFileReader>(bytes, allocator);
        }
        return found;
    }
    bool corrupt = true;

  private:
    MemoryLibrary* inner_;
};

} // namespace

TEST_CASE("static export: a file that does not check once copied is never left in the library")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    Corrupt wrong(library);
    FolderSink sink;
    const auto done = export_static_library(wrong, sink, options_for());
    REQUIRE_FALSE(done);
    CHECK(done.error().category() == Category::integrity);
    CHECK_FALSE(sink.kept_out.empty()); // thrown away by end(false)
    CHECK(std::ranges::none_of(
        sink.files, [](const auto& file) { return file.first.starts_with("v1/blobs/"); }));
    // And no lantern.json: a reader never sees a handshake without its files
    CHECK_FALSE(sink.files.contains("lantern.json"));
}

namespace
{

// A library that is only titles, as an app's own can be: images as it likes.
class OnlyTitles final : public Library
{
  public:
    Vector<Title> list;
    Result<Vector<String>> platforms(const Allocator& allocator) override
    {
        Vector<String> out(allocator);
        out.emplace_back("switch");
        return out;
    }
    Result<Vector<App>> apps(const AppsFilter&, const Allocator& allocator) override
    {
        return Vector<App>(allocator);
    }
    Result<std::optional<LibraryFile>> file(std::string_view, const Allocator&) override
    {
        return std::optional<LibraryFile> {};
    }
    bool offers_titles() override { return true; }
    Result<Vector<Title>> titles(std::string_view, const Allocator& allocator) override
    {
        return Vector<Title>(list, allocator);
    }
};

Image image_at(std::string_view url, std::optional<bool> external = std::nullopt)
{
    Image image;
    image.url      = url;
    image.external = external;
    return image;
}

} // namespace

TEST_CASE("static export: the images a static library can point at (L-21.1-2)")
{
    OnlyTitles library;
    Title title;
    title.platform = "switch";
    title.title_id = "0100AA0000010000";
    title.name     = "Zebra Run";
    title.language = "en";
    title.icon     = image_at("/api/lantern/v1/media/icon.png"); // on the server's own origin: no file here
    title.banner   = image_at("HTTPS://images.example.org/zebra.jpg"); // elsewhere: marked external
    title.screenshots.push_back(image_at("shots/one.jpg")); // relative: as it is
    title.screenshots.push_back(image_at("/api/lantern/v1/media/two.png")); // dropped
    title.screenshots.push_back(image_at("http://images.example.org/three.jpg", true)); // already external
    title.screenshots.push_back(image_at("ftp://images.example.org/four.jpg")); // not an address of the web
    library.list.push_back(title);

    FolderSink sink;
    REQUIRE(export_static_library(library, sink, options_for()));
    MemoryFiles files(sink.files);
    auto shelf = StaticLibrary::open(files);
    REQUIRE(shelf);
    REQUIRE(*shelf);
    CHECK((*shelf)->handshake().features.titles == 1);
    const auto read = (*shelf)->title("switch", "0100AA0000010000");
    REQUIRE(read);
    REQUIRE(*read);
    CHECK_FALSE((*read)->icon);
    REQUIRE((*read)->banner);
    CHECK((*read)->banner->external == true);
    REQUIRE((*read)->screenshots.size() == 2);
    CHECK((*read)->screenshots[0].url == "shots/one.jpg");
    CHECK((*read)->screenshots[1].external == true);
    // The page's item is the file's document, without its schema
    const std::string& page = sink.files["v1/titles/switch/pages/1.json"];
    const std::string& one  = sink.files["v1/titles/switch/0100AA0000010000.json"];
    CHECK(one.starts_with(R"({"schema":1,)"));
    CHECK(page.find(one.substr(12, one.size() - 13)) != std::string::npos);
}

TEST_CASE("static export: the cheat sets with their texts, a document per title")
{
    MemoryLibrary library("/api/lantern");
    fill(library);
    CheatWrite set;
    set.platform = "switch";
    set.title_id = "0100AA0000010000";
    set.build_id = "AB12CD34EF560789";
    set.source   = "Community list";
    set.text     = "[Moon jump]\n04000000 00ABC010 0000FFFF\n";
    REQUIRE(library.add_cheat(set));
    set.source = "Mira";
    set.text   = "[Slow comets]\n04000000 0011A0C8 00000001\n";
    REQUIRE(library.add_cheat(set));

    FolderSink sink;
    REQUIRE(export_static_library(library, sink, options_for()));
    MemoryFiles files(sink.files);
    auto shelf = StaticLibrary::open(files);
    REQUIRE(shelf);
    REQUIRE(*shelf);
    CHECK((*shelf)->handshake().features.cheats == 1);
    CHECK(std::ranges::any_of(
        (*shelf)->handshake().account.scopes, [](const String& scope) { return scope == "cheats"; }));
    const auto sets = (*shelf)->cheats("switch", "0100AA0000010000");
    REQUIRE(sets);
    REQUIRE(*sets);
    REQUIRE((*sets)->cheats.size() == 2);
    CHECK((*sets)->cheats[0].source == "Community list");
    const auto text = (*shelf)->cheat_text((*sets)->cheats[0]);
    REQUIRE(text);
    CHECK(*text == "[Moon jump]\n04000000 00ABC010 0000FFFF\n");
    const auto none = (*shelf)->cheats("switch", "0100AA0000020000");
    REQUIRE(none);
    CHECK((*none)->cheats.empty());
}
