// A folder of files as a BlobStore (include/lantern/persist.hpp): the durable stores, the event log and the
// server's secret of a server that runs on a POSIX system. One blob is one file of the same name, written to
// a temporary file, synced and renamed over the old one (so that a crash leaves the old bytes or the new
// ones), in mode 0600 inside a folder of mode 0700. Linux, the BSDs and macOS.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <lantern/persist.hpp>

namespace lantern::posix
{

class DirectoryBlobStore final : public BlobStore
{
  public:
    // Opens the folder `directory`, creating it (mode 0700) when it is not there; its parent must exist.
    // `sync_appends`: sync the file after each append (an event is not lost to a power cut, at the price
    // of a disk write per event); false leaves it to the system.
    [[nodiscard]] static Result<DirectoryBlobStore> open(
        std::string_view directory, bool sync_appends = true);

    DirectoryBlobStore(const DirectoryBlobStore&)            = delete;
    DirectoryBlobStore& operator=(const DirectoryBlobStore&) = delete;
    DirectoryBlobStore(DirectoryBlobStore&& other) noexcept;
    DirectoryBlobStore& operator=(DirectoryBlobStore&& other) noexcept;
    ~DirectoryBlobStore() override;

    [[nodiscard]] Result<std::optional<String>> read(
        std::string_view name, std::size_t max_bytes, const Allocator& allocator) override;
    [[nodiscard]] Result<void> write(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] Result<void> append(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] Result<void> remove(std::string_view name) override;

  private:
    DirectoryBlobStore(int directory, bool sync_appends) noexcept
        : directory_(directory)
        , sync_appends_(sync_appends)
    {
    }

    int directory_     = -1;
    bool sync_appends_ = true;
};

} // namespace lantern::posix
