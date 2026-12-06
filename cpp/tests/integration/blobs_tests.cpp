// The POSIX folder of blobs (adapters/posix/posix_blobs.hpp) under the durable stores: files in a real
// folder, written whole and renamed, appended to, removed, and read back by a store that opens again.
#include <doctest.h>

#include <array>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <lantern/lantern.hpp>

#include "posix_blobs.hpp"
#include "posix_static.hpp"

using namespace lantern;

namespace
{

// A folder of its own, removed with its files.
class TempDir
{
  public:
    TempDir()
    {
        std::string pattern = std::string(std::getenv("TMPDIR") != nullptr ? std::getenv("TMPDIR") : "/tmp")
            + "/lantern-blobs-XXXXXX";
        REQUIRE(::mkdtemp(pattern.data()) != nullptr);
        path_ = pattern;
    }
    TempDir(const TempDir&)            = delete;
    TempDir& operator=(const TempDir&) = delete;
    ~TempDir()
    {
        for (const char* name : { "one", "two", "sync.lea", "accounts", ".one.tmp", "events" })
            ::unlink((path_ + "/" + name).c_str());
        ::unlink((path_ + "/link").c_str());
        ::rmdir(path_.c_str());
    }
    [[nodiscard]] const std::string& path() const { return path_; }

  private:
    std::string path_;
};

} // namespace

TEST_CASE("blobs on disk: written whole, appended, read, removed, in files of mode 0600")
{
    const TempDir dir;
    auto blobs = posix::DirectoryBlobStore::open(dir.path() + "/state");
    REQUIRE(blobs);
    struct stat folder
    {
    };
    REQUIRE(::stat((dir.path() + "/state").c_str(), &folder) == 0);
    CHECK((folder.st_mode & 0777) == 0700);
    ::rmdir((dir.path() + "/state").c_str());

    auto here = posix::DirectoryBlobStore::open(dir.path());
    REQUIRE(here);
    posix::DirectoryBlobStore& store = *here;
    CHECK_FALSE(store.read("one", 100, Allocator {})->has_value());
    REQUIRE(store.write("one", "abc"));
    REQUIRE(store.write("one", "abcdef"));
    REQUIRE(store.append("one", "gh"));
    REQUIRE(store.append("two", "x\n"));
    CHECK(**store.read("one", 100, Allocator {}) == "abcdefgh");
    CHECK(**store.read("two", 100, Allocator {}) == "x\n");
    CHECK(store.read("one", 4, Allocator {}).error().category() == Category::limit);
    struct stat file
    {
    };
    REQUIRE(::stat((dir.path() + "/one").c_str(), &file) == 0);
    CHECK((file.st_mode & 0777) == 0600);
    // No temporary file is left behind
    CHECK(::access((dir.path() + "/.one.tmp").c_str(), F_OK) != 0);

    REQUIRE(store.remove("one"));
    REQUIRE(store.remove("one"));
    CHECK_FALSE(store.read("one", 100, Allocator {})->has_value());

    // Names that are not plain file names never reach the disk, and a link is not followed
    CHECK(store.write("../escape", "x").error().category() == Category::usage);
    CHECK(store.read(".hidden", 10, Allocator {}).error().category() == Category::usage);
    REQUIRE(::symlink("/etc/hostname", (dir.path() + "/link").c_str()) == 0);
    CHECK_FALSE(store.read("link", 100, Allocator {}).has_value());
    // A write replaces the link itself, never what it points to
    REQUIRE(store.write("link", "x"));
    CHECK(**store.read("link", 100, Allocator {}) == "x");

    CHECK(posix::DirectoryBlobStore::open(dir.path() + "/missing/deeper").error().category()
        == Category::storage);
}

TEST_CASE("blobs on disk: a durable store reads back what the one before it wrote")
{
    const TempDir dir;
    auto blobs = posix::DirectoryBlobStore::open(dir.path());
    REQUIRE(blobs);
    constexpr std::array<std::string_view, 1> scopes { "library" };
    {
        auto store = DurableAccountStore::open(*blobs);
        REQUIRE(store);
        REQUIRE((*store)->add_account("lea", scopes, false, 1'793'000'000));
        REQUIRE((*store)->add_token("et_lea-token", "lea", "A console", scopes));
    }
    auto again = DurableAccountStore::open(*blobs);
    REQUIRE(again);
    CHECK((*again)->state() == DurableState::loaded);
    CHECK((*again)->account("lea", Allocator {})->has_value());
    CHECK((*again)->device_of(Sha256::of(std::string_view("et_lea-token")), 1, Allocator {})->has_value());

    DurableEventLog log(*blobs);
    REQUIRE(log.reset("e1", 0, {}));
    REQUIRE(log.append(R"({"q":1})"));
    DurableEventLog reader(*blobs);
    const auto contents = reader.load(Allocator {});
    REQUIRE(contents);
    REQUIRE(contents->has_value());
    CHECK((*contents)->lines.size() == 1);
    ::unlink((dir.path() + "/events").c_str());
}

TEST_CASE("static sink on disk: a .part that is a link is replaced, never followed")
{
    const TempDir dir;
    const std::string victim = dir.path() + "/victim";
    {
        const int fd = ::open(victim.c_str(), O_WRONLY | O_CREAT, 0600);
        REQUIRE(fd >= 0);
        REQUIRE(::write(fd, "keep", 4) == 4);
        ::close(fd);
    }
    auto sink = posix::DirectoryStaticSink::open(dir.path() + "/site");
    REQUIRE(sink);
    REQUIRE(::symlink(victim.c_str(), (dir.path() + "/site/page.json.part").c_str()) == 0);
    REQUIRE(sink->begin("page.json"));
    const std::string text = "new";
    REQUIRE(sink->append(std::as_bytes(std::span(text))));
    REQUIRE(sink->end(true));

    char got[8] {};
    const int fd = ::open(victim.c_str(), O_RDONLY);
    REQUIRE(fd >= 0);
    CHECK(::read(fd, got, sizeof got) == 4);
    ::close(fd);
    CHECK(std::string(got, 4) == "keep");
    struct stat file
    {
    };
    REQUIRE(::stat((dir.path() + "/site/page.json").c_str(), &file) == 0);
    CHECK(file.st_size == 3);
    ::unlink((dir.path() + "/site/page.json").c_str());
    ::unlink(victim.c_str());
    ::rmdir((dir.path() + "/site").c_str());
}
