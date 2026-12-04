// Writing a static library (SPEC.md § 21): a Library written as the files of § 21.1, for a web host (GitHub
// Pages, a NAS), a USB key or an SD card, with no server at all. The reading side is static_library.hpp.
//
// - export_static_library() reads a Library (what a server would serve: its apps, titles, homebrew and cheat
//   sets, and their files) and writes lantern.json and v1/ into a StaticSink, the folder or the storage the
//   app gives (adapters/posix has the folder of a desktop: posix_static.hpp).
// - The documents are those a server answers: the apps, titles and homebrew sorted by name as § 2.3 compares
//   names (caseless.hpp), then by id; cut into pages of `page_size`, their cursors fixed ("2", "3"... and
//   null on the last); every file by its SHA-256 at v1/blobs/sha256/<hex>, its chunk index (§ 22.1) at
//   v1/chunks/sha256/<hex>.json, a cheat set's text at v1/cheats/<id>.txt. The same library gives the same
//   files, byte for byte, but for `generated`.
// - A file is copied as it is, and checked again once copied, as a reader will check it (§ 6.6): a file
//   that is not the one of its SHA-256 is never left in the library.
// - An export replaces the lantern.json and v1/ of an earlier one, and nothing else of the folder. It writes
//   nothing over a lantern.json of a newer schema (§ 3.2), nor beside a v1/ that no earlier export wrote, and
//   keeps the members of the lantern.json it replaces that it does not know. v1/ is written whole, then
//   lantern.json last, so that a reader never sees a handshake without its pages.
// - What a static library cannot answer is not written (§ 21.2): sections, changes, saves, requests, pairing,
//   events, peers, sync and the rest; `features` says 0 for them.
//
// Titles are images by relative path or external address only (L-21.1-2): an image the library holds on its
// own server (a path from "/") has no file here and is left out of the document; an address of elsewhere is
// marked `external`.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/error.hpp>
#include <lantern/memory.hpp>
#include <lantern/server.hpp>

namespace lantern
{

// Where a static library is written: a folder, a card, memory. The generator calls it from one thread, one
// file at a time: begin(), append() as many times as it needs, then end().
class StaticSink
{
  public:
    StaticSink()                             = default;
    StaticSink(const StaticSink&)            = default;
    StaticSink(StaticSink&&)                 = default;
    StaticSink& operator=(const StaticSink&) = default;
    StaticSink& operator=(StaticSink&&)      = default;
    virtual ~StaticSink()                    = default;

    // The bytes of the lantern.json that is there, or nothing when there is none.
    [[nodiscard]] virtual Result<std::optional<String>> read_handshake(const Allocator& allocator) = 0;
    // Whether a v1/ is there.
    [[nodiscard]] virtual Result<bool> has_tree() = 0;
    // Removes v1/ and everything in it.
    [[nodiscard]] virtual Result<void> remove_tree() = 0;

    // Starts the file at `path` (relative to the root, is_static_path(), its folders made when they are not
    // there). The file is seen by a reader only once end(true) has been called: a sink writes it under
    // another name, then renames it, so that a reader never gets half a file (lantern.json especially).
    [[nodiscard]] virtual Result<void> begin(std::string_view path)             = 0;
    [[nodiscard]] virtual Result<void> append(std::span<const std::byte> bytes) = 0;
    // Ends the file; `keep` false throws what was written away (a file that did not check).
    [[nodiscard]] virtual Result<void> end(bool keep) = 0;
};

struct StaticExportOptions
{
    // The library's uid, which never changes (§ 4.2: a UUID of version 4 or 7, in lower case), and its name.
    std::string_view uid;
    std::string_view name;
    // The language of its texts, asked of Library::titles() and Library::homebrew().
    std::string_view language = "en";
    // When it was generated, UTC: "2026-12-04T10:00:00Z". The core has no clock: the app gives the time.
    std::string_view generated;
    // The software that wrote it; the SDK's own when empty.
    std::string_view software_name;
    std::string_view software_version;
    // The platforms to write; empty: every one the library has something for.
    std::span<const std::string_view> platforms;
    // Items per page, 1 to 1000 (§ 21.2).
    std::size_t page_size = 100;
};

struct StaticExportSummary
{
    using allocator_type = Allocator;

    std::size_t documents = 0; // JSON documents, lantern.json included
    std::size_t files     = 0; // packages and cheat texts copied
    std::size_t indexes   = 0; // chunk indexes
    Vector<String> platforms; // the platforms written, sorted

    StaticExportSummary()
        : StaticExportSummary(allocator_type {})
    {
    }
    explicit StaticExportSummary(const allocator_type& allocator)
        : platforms(allocator)
    {
    }
    StaticExportSummary(const StaticExportSummary& other, const allocator_type& allocator)
        : documents(other.documents)
        , files(other.files)
        , indexes(other.indexes)
        , platforms(other.platforms, allocator)
    {
    }
    StaticExportSummary(StaticExportSummary&& other, const allocator_type& allocator)
        : documents(other.documents)
        , files(other.files)
        , indexes(other.indexes)
        , platforms(std::move(other.platforms), allocator)
    {
    }
    StaticExportSummary(const StaticExportSummary&)            = default;
    StaticExportSummary(StaticExportSummary&&) noexcept        = default;
    StaticExportSummary& operator=(const StaticExportSummary&) = default;
    StaticExportSummary& operator=(StaticExportSummary&&)      = default;
    ~StaticExportSummary()                                     = default;
};

// Writes `library` as a static library into `sink`. The families it writes are those the library offers
// (apps always; titles, homebrew and cheats when it says so). Errors: Category::usage for options the
// protocol does not allow, a document that is not what a static library may hold (a file the library does
// not have, of another size or SHA-256), a lantern.json written by a newer schema (nothing is written then),
// or a v1/ that no earlier export wrote; Category::integrity for a file that did not check once copied;
// the library's and the sink's own errors as they are. Nothing is written until every document is built.
[[nodiscard]] Result<StaticExportSummary> export_static_library(
    Library& library, StaticSink& sink, const StaticExportOptions& options, const Allocator& allocator = {});

} // namespace lantern
