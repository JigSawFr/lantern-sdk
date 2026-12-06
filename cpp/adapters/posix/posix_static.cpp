#include "posix_static.hpp"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace lantern::posix
{

namespace
{

constexpr std::size_t max_handshake = std::size_t { 32 } * 1024 * 1024; // § 13: a JSON document

Error system_error(std::string_view what)
{
    std::string text(what);
    text.append(": ").append(std::strerror(errno));
    return Error::make(Category::storage, text);
}

} // namespace

Result<DirectoryStaticSink> DirectoryStaticSink::open(std::string_view directory)
{
    std::string path(directory);
    if (path.empty())
        return fail(Category::usage, "a static library needs a folder");
    if (::mkdir(path.c_str(), 0755) != 0 && errno != EEXIST)
        return std::unexpected(system_error("the folder of the static library"));
    struct stat info
    {
    };
    if (::stat(path.c_str(), &info) != 0 || !S_ISDIR(info.st_mode))
        return fail(Category::usage, "the folder of the static library is not a folder");
    return DirectoryStaticSink(std::move(path));
}

DirectoryStaticSink::DirectoryStaticSink(DirectoryStaticSink&& other) noexcept
    : directory_(std::move(other.directory_))
    , target_(std::move(other.target_))
    , temporary_(std::move(other.temporary_))
    , fd_(std::exchange(other.fd_, -1))
{
}

DirectoryStaticSink& DirectoryStaticSink::operator=(DirectoryStaticSink&& other) noexcept
{
    if (this != &other)
    {
        discard();
        directory_ = std::move(other.directory_);
        target_    = std::move(other.target_);
        temporary_ = std::move(other.temporary_);
        fd_        = std::exchange(other.fd_, -1);
    }
    return *this;
}

DirectoryStaticSink::~DirectoryStaticSink()
{
    discard();
}

void DirectoryStaticSink::discard() noexcept
{
    if (fd_ >= 0)
    {
        ::close(fd_);
        ::unlink(temporary_.c_str());
        fd_ = -1;
    }
}

Result<std::optional<String>> DirectoryStaticSink::read_handshake(const Allocator& allocator)
{
    const std::string path = directory_ + "/lantern.json";
    const int fd           = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        if (errno == ENOENT)
            return std::optional<String> {};
        return std::unexpected(system_error("lantern.json"));
    }
    String out(allocator);
    std::array<char, 4096> buffer {};
    for (;;)
    {
        const ssize_t got = ::read(fd, buffer.data(), buffer.size());
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
        {
            ::close(fd);
            return std::unexpected(system_error("lantern.json"));
        }
        if (got == 0)
            break;
        out.append(buffer.data(), static_cast<std::size_t>(got));
        if (out.size() > max_handshake)
        {
            ::close(fd);
            return fail(Category::limit, "lantern.json is above SPEC.md 13's limit of a document");
        }
    }
    ::close(fd);
    return std::optional<String>(std::move(out));
}

Result<bool> DirectoryStaticSink::has_tree()
{
    std::error_code ec;
    const bool there = std::filesystem::exists(std::filesystem::path(directory_) / "v1", ec);
    if (ec)
        return fail(Category::storage, "v1/ cannot be looked at");
    return there;
}

Result<void> DirectoryStaticSink::remove_tree()
{
    std::error_code ec;
    std::filesystem::remove_all(std::filesystem::path(directory_) / "v1", ec);
    if (ec)
        return fail(Category::storage, "v1/ cannot be removed");
    return {};
}

Result<void> DirectoryStaticSink::begin(std::string_view path)
{
    if (fd_ >= 0)
        return fail(Category::usage, "a file is still being written");
    target_ = directory_ + "/" + std::string(path);
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(target_).parent_path(), ec);
    if (ec)
        return fail(Category::storage, "a folder of the static library cannot be made");
    temporary_ = target_ + ".part";
    // What an earlier run left under this name (or a link someone put there) goes first: unlink removes a
    // link, never what it points to. Then the name is made, and only if it is free, without following a link.
    if (::unlink(temporary_.c_str()) != 0 && errno != ENOENT)
        return std::unexpected(system_error("a file of the static library"));
    fd_ = ::open(temporary_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd_ < 0)
        return std::unexpected(system_error("a file of the static library"));
    return {};
}

Result<void> DirectoryStaticSink::append(std::span<const std::byte> bytes)
{
    if (fd_ < 0)
        return fail(Category::usage, "no file is being written");
    while (!bytes.empty())
    {
        const ssize_t put = ::write(fd_, bytes.data(), bytes.size());
        if (put < 0 && errno == EINTR)
            continue;
        if (put < 0)
            return std::unexpected(system_error("a file of the static library"));
        bytes = bytes.subspan(static_cast<std::size_t>(put));
    }
    return {};
}

Result<void> DirectoryStaticSink::end(bool keep)
{
    if (fd_ < 0)
        return fail(Category::usage, "no file is being written");
    const int fd = std::exchange(fd_, -1);
    // Synced before it takes its name: a file the library lists is the whole file after a power cut too
    const bool synced = keep && ::fsync(fd) == 0;
    const int closed  = ::close(fd);
    if (!keep || !synced || closed != 0)
    {
        ::unlink(temporary_.c_str());
        return keep ? Result<void>(std::unexpected(system_error("a file of the static library")))
                    : Result<void> {};
    }
    if (::rename(temporary_.c_str(), target_.c_str()) != 0)
    {
        const Error error = system_error("a file of the static library");
        ::unlink(temporary_.c_str());
        return std::unexpected(error);
    }
    // The rename itself must outlive a power cut: the folder that holds the name is synced too (best effort,
    // the file is already whole)
    const std::string folder = std::filesystem::path(target_).parent_path().string();
    if (const int dir = ::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dir >= 0)
    {
        (void)::fsync(dir);
        ::close(dir);
    }
    return {};
}

} // namespace lantern::posix
