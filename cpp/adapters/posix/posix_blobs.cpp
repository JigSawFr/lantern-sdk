#include "posix_blobs.hpp"

#include <array>
#include <cerrno>
#include <string>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace lantern::posix
{

namespace
{

// Writes all of `bytes`.
bool write_all(int fd, std::string_view bytes) noexcept
{
    while (!bytes.empty())
    {
        const ssize_t put = ::write(fd, bytes.data(), bytes.size());
        if (put < 0 && errno == EINTR)
            continue;
        if (put <= 0)
            return false;
        bytes.remove_prefix(static_cast<std::size_t>(put));
    }
    return true;
}

} // namespace

Result<DirectoryBlobStore> DirectoryBlobStore::open(std::string_view directory, bool sync_appends)
{
    const std::string path(directory);
    if (path.empty())
        return fail(Category::usage, "a folder's name is not empty");
    if (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST)
        return fail(Category::storage, "the blobs' folder cannot be made");
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return fail(Category::storage, "the blobs' folder cannot be opened");
    return DirectoryBlobStore(fd, sync_appends);
}

DirectoryBlobStore::DirectoryBlobStore(DirectoryBlobStore&& other) noexcept
    : directory_(std::exchange(other.directory_, -1))
    , sync_appends_(other.sync_appends_)
{
}

DirectoryBlobStore& DirectoryBlobStore::operator=(DirectoryBlobStore&& other) noexcept
{
    std::swap(directory_, other.directory_);
    sync_appends_ = other.sync_appends_;
    return *this;
}

DirectoryBlobStore::~DirectoryBlobStore()
{
    if (directory_ >= 0)
        ::close(directory_);
}

Result<std::optional<String>> DirectoryBlobStore::read(
    std::string_view name, std::size_t max_bytes, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::string file(name);
    const int fd = ::openat(directory_, file.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
    {
        if (errno == ENOENT)
            return std::optional<String> {};
        return fail(Category::storage, "a blob cannot be opened");
    }
    String out(allocator);
    std::array<char, 16384> chunk {};
    for (;;)
    {
        const ssize_t got = ::read(fd, chunk.data(), chunk.size());
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
        {
            ::close(fd);
            return fail(Category::storage, "a blob cannot be read");
        }
        if (got == 0)
            break;
        if (out.size() + static_cast<std::size_t>(got) > max_bytes)
        {
            ::close(fd);
            return fail(Category::limit, "the blob is larger than the reader takes");
        }
        out.append(chunk.data(), static_cast<std::size_t>(got));
    }
    ::close(fd);
    return std::optional<String>(std::move(out));
}

Result<void> DirectoryBlobStore::write(std::string_view name, std::string_view bytes)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::string file(name);
    const std::string temporary = "." + file + ".tmp";
    const int fd                = ::openat(
        directory_, temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return fail(Category::storage, "a blob cannot be written");
    const bool written = write_all(fd, bytes) && ::fsync(fd) == 0;
    ::close(fd);
    if (!written || ::renameat(directory_, temporary.c_str(), directory_, file.c_str()) != 0)
    {
        ::unlinkat(directory_, temporary.c_str(), 0);
        return fail(Category::storage, "a blob cannot be written");
    }
    // The rename itself must outlive a crash
    if (::fsync(directory_) != 0)
        return fail(Category::storage, "a blob's folder cannot be synced");
    return {};
}

Result<void> DirectoryBlobStore::append(std::string_view name, std::string_view bytes)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::string file(name);
    const int fd
        = ::openat(directory_, file.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return fail(Category::storage, "a blob cannot be appended to");
    const bool written = write_all(fd, bytes) && (!sync_appends_ || ::fsync(fd) == 0);
    ::close(fd);
    if (!written)
        return fail(Category::storage, "a blob cannot be appended to");
    return {};
}

Result<void> DirectoryBlobStore::remove(std::string_view name)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::string file(name);
    if (::unlinkat(directory_, file.c_str(), 0) != 0 && errno != ENOENT)
        return fail(Category::storage, "a blob cannot be removed");
    if (::fsync(directory_) != 0)
        return fail(Category::storage, "a blob's folder cannot be synced");
    return {};
}

} // namespace lantern::posix
