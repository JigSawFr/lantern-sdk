// A folder as the StaticSink (include/lantern/static_export.hpp) of a static library: a web host's folder, a
// USB key, an SD card that a POSIX system mounts. A file is written under a temporary name in its folder and
// renamed when it ends, so that a reader of the folder never sees half a file. Linux, the BSDs and macOS.
#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <lantern/static_export.hpp>

namespace lantern::posix
{

class DirectoryStaticSink final : public StaticSink
{
  public:
    // The folder `directory`, made when it is not there (its parent must exist).
    [[nodiscard]] static Result<DirectoryStaticSink> open(std::string_view directory);

    DirectoryStaticSink(const DirectoryStaticSink&)            = delete;
    DirectoryStaticSink& operator=(const DirectoryStaticSink&) = delete;
    DirectoryStaticSink(DirectoryStaticSink&& other) noexcept;
    DirectoryStaticSink& operator=(DirectoryStaticSink&& other) noexcept;
    ~DirectoryStaticSink() override;

    [[nodiscard]] Result<std::optional<String>> read_handshake(const Allocator& allocator) override;
    [[nodiscard]] Result<bool> has_tree() override;
    [[nodiscard]] Result<void> remove_tree() override;
    [[nodiscard]] Result<void> begin(std::string_view path) override;
    [[nodiscard]] Result<void> append(std::span<const std::byte> bytes) override;
    [[nodiscard]] Result<void> end(bool keep) override;

  private:
    explicit DirectoryStaticSink(std::string directory)
        : directory_(std::move(directory))
    {
    }
    void discard() noexcept;

    std::string directory_;
    std::string target_; // the file being written, and the name it is written under
    std::string temporary_;
    int fd_ = -1;
};

} // namespace lantern::posix
