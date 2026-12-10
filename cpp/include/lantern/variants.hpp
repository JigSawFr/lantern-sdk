// Packages a device cannot use and variants of one game (SPEC.md § 6.1,
// Annex B.15): whether a client installs an app, which update an installed
// app already contains, and which variant it prefers by default.
#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/memory.hpp>
#include <lantern/types.hpp>

namespace lantern
{

enum class Install : std::uint8_t
{
    install, // the client knows the format and every token, and the device has no update inside
    unavailable, // listed, not installed, with `reasons`
};

struct InstallDecision
{
    using allocator_type = Allocator;

    Install verdict = Install::install;
    // For people, one each: "format 'xcz'", "requires 'sigpatch'", "already included by an installed app".
    Vector<String> reasons;

    InstallDecision()
        : InstallDecision(allocator_type {})
    {
    }
    explicit InstallDecision(const allocator_type& allocator)
        : reasons(allocator)
    {
    }
    InstallDecision(const InstallDecision& other, const allocator_type& allocator)
        : verdict(other.verdict)
        , reasons(other.reasons, allocator)
    {
    }
    InstallDecision(InstallDecision&& other, const allocator_type& allocator)
        : verdict(other.verdict)
        , reasons(std::move(other.reasons), allocator)
    {
    }
    InstallDecision(const InstallDecision&)            = default;
    InstallDecision(InstallDecision&&) noexcept        = default;
    InstallDecision& operator=(const InstallDecision&) = default;
    InstallDecision& operator=(InstallDecision&&)      = default;
    ~InstallDecision()                                 = default;
};

// § 6.1: whether a client installs `app`. `formats`: the package formats it
// knows; `satisfies`: the `requires` tokens it knows and the device provides;
// `installed`: the apps the device has installed. A format or a token it does
// not know is refused as one it cannot satisfy (L-6.1-3, L-6.1-4), and so is
// an update that an installed app includes (L-6.1-5).
[[nodiscard]] InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App> installed = {},
    const Allocator& allocator = {});
// The same, with the installed apps as pointers (apps held in several pages).
[[nodiscard]] InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App* const> installed,
    const Allocator& allocator = {});

// L-6.1-5: whether `app` is an update that an installed app `includes` at its
// `version_code` or above.
[[nodiscard]] bool included(const App& app, std::span<const App> installed) noexcept;
[[nodiscard]] bool included(const App& app, std::span<const App* const> installed) noexcept;

// Annex B.15: the variant to install by default among apps that share an
// `app_id` and a `version_code`: the fewest `requires`, then the smallest
// `size`, then the smaller `id`, so that two clients agree. Nothing for no
// variant. The pointer is into `variants`.
[[nodiscard]] const App* prefer_variant(std::span<const App> variants) noexcept;
[[nodiscard]] const App* prefer_variant(std::span<const App* const> variants) noexcept;

// Annex A.1, L-A.1-4: a file on FAT32 holds 4 GiB - 1 bytes at most.
inline constexpr std::uint64_t nup_part = 4294967295ULL;

// A file a client writes for a `nup`: its path on the card and its size.
struct NupFile
{
    using allocator_type = Allocator;

    String path;
    std::uint64_t size = 0;

    NupFile()
        : NupFile(allocator_type {})
    {
    }
    explicit NupFile(const allocator_type& allocator)
        : path(allocator)
    {
    }
    NupFile(const NupFile& other, const allocator_type& allocator)
        : path(other.path, allocator)
        , size(other.size)
    {
    }
    NupFile(NupFile&& other, const allocator_type& allocator)
        : path(std::move(other.path), allocator)
        , size(other.size)
    {
    }
    NupFile(const NupFile&)            = default;
    NupFile(NupFile&&) noexcept        = default;
    NupFile& operator=(const NupFile&) = default;
    NupFile& operator=(NupFile&&)      = default;
    ~NupFile()                         = default;
};

// Annex A.1, L-A.1-2 and L-A.1-4: where a client writes a `nup` and in which
// parts. One file `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32
// (`fat32`) a file over `nup_part` bytes in parts of at most that many bytes,
// `....nup.001`, `....nup.002` and so on, in order. `<name>` is `title` without
// the characters the file systems forbid (`/ \ : " * ? < > |` and control
// characters), the spaces and dots at its ends trimmed, and cut at a code
// point so that every name stays under 255 bytes (`game` when nothing is
// left). The file is written as `<path>.part` first and renamed once its
// SHA-256 is checked (L-A.1-3, not in this list).
[[nodiscard]] Vector<NupFile> nup_files(std::string_view title, std::string_view app_id,
    std::int64_t version_code, std::uint64_t size, bool fat32, const Allocator& allocator = {});

} // namespace lantern
