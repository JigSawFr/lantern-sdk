// Durable state for a server: where it keeps what must outlive a restart.
//
// The core does no file I/O of its own (a console has an SD card, a PC a
// folder, an app maybe a database). A BlobStore is the one thing it asks of
// the platform: named blobs of bytes, replaced whole, appended to, removed.
// The durable stores (durable_stores.hpp), the event log below and the
// server's secret are built on it; adapters/posix has a folder of files.
//
// Every document written is a JSON object with an integer `schema` (the
// repository's rule for a format one version writes and another reads): a
// reader skips the keys it does not know, and a file whose `schema` is newer
// than its own counts as absent, without an error, and is never written over
// (the store then refuses its changes with Category::storage rather than
// lose the newer file). A file that is rewritten keeps the keys it did not
// know.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>

#include <lantern/device_key.hpp>
#include <lantern/error.hpp>
#include <lantern/memory.hpp>

namespace lantern
{

// The `schema` the durable documents are written with.
inline constexpr std::uint64_t durable_schema = 1;

// Whether `name` may name a blob: 1 to 96 letters, digits, '.', '_' and '-',
// not starting with '.'. An adapter that keeps blobs as files may rely on it.
[[nodiscard]] bool is_blob_name(std::string_view name) noexcept;

// What a durable store found where it keeps its data.
enum class DurableState : std::uint8_t
{
    nothing, // no blob yet: the store starts empty
    loaded, // read
    newer, // written by a later version of the format: treated as absent, and never written over
};

// Named blobs. A method that fails gives Category::storage. Calls may come from several threads; the
// durable stores call one blob from one thread at a time.
class BlobStore
{
  public:
    BlobStore()                            = default;
    BlobStore(const BlobStore&)            = default;
    BlobStore(BlobStore&&)                 = default;
    BlobStore& operator=(const BlobStore&) = default;
    BlobStore& operator=(BlobStore&&)      = default;
    virtual ~BlobStore()                   = default;

    // The blob's bytes, or nothing when there is none. Category::limit when it is larger than `max_bytes`.
    [[nodiscard]] virtual Result<std::optional<String>> read(
        std::string_view name, std::size_t max_bytes, const Allocator& allocator)
        = 0;
    // Replaces the blob whole, all or nothing: a reader (after a crash too) sees the old bytes or the new
    // ones, never a mix.
    [[nodiscard]] virtual Result<void> write(std::string_view name, std::string_view bytes) = 0;
    // Adds `bytes` to the end of the blob, creating it. After a crash a blob may end in part of what was
    // appended; its readers cope.
    [[nodiscard]] virtual Result<void> append(std::string_view name, std::string_view bytes) = 0;
    // Removes the blob; a blob that is not there is not an error.
    [[nodiscard]] virtual Result<void> remove(std::string_view name) = 0;
};

// Blobs in memory, for tests and for a server that keeps nothing. `set_failing(true)` makes every call that
// changes something fail, to see how a store copes.
class MemoryBlobStore final : public BlobStore
{
  public:
    explicit MemoryBlobStore(const Allocator& allocator = {});

    [[nodiscard]] Result<std::optional<String>> read(
        std::string_view name, std::size_t max_bytes, const Allocator& allocator) override;
    [[nodiscard]] Result<void> write(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] Result<void> append(std::string_view name, std::string_view bytes) override;
    [[nodiscard]] Result<void> remove(std::string_view name) override;

    void set_failing(bool failing);
    // The names kept, in order.
    [[nodiscard]] Vector<String> names(const Allocator& allocator) const;

  private:
    Allocator allocator_;
    mutable std::mutex mutex_;
    bool failing_ = false;
    std::pmr::map<String, String> blobs_;
};

// The secret a server seals its cursors and `since` tokens with
// (ServerOptions::secret), kept so that they survive a restart: read from
// the blob `name`, or drawn from `random` and written there. `kept` is false
// when it could not be written (a newer document sits there): the secret is
// then good for this run only.
struct DurableSecret
{
    std::array<std::uint8_t, 32> secret {};
    bool kept = false;
};
[[nodiscard]] Result<DurableSecret> durable_secret(
    BlobStore& blobs, std::string_view name, RandomSource& random, const Allocator& allocator = {});

// What an event log gives back (see EventLog::load).
struct EventLogContents
{
    using allocator_type = Allocator;

    String epoch; // changes when the log starts over: an id of another epoch is too old
    std::uint64_t floor = 0; // the events up to this one are gone
    Vector<String> lines; // the events kept, oldest first, one JSON document each

    explicit EventLogContents(const allocator_type& allocator = {})
        : epoch(allocator)
        , lines(allocator)
    {
    }
};

// Where a server keeps its event journal (§ 18) so that an event id outlives a restart
// (ServerOptions::event_log). The server writes and reads the lines (JSON documents of its own);
// the log only keeps them in order. A failing method gives Category::storage: the server goes on,
// its journal in memory, and only a restart loses what the log did not get.
class EventLog
{
  public:
    EventLog()                           = default;
    EventLog(const EventLog&)            = default;
    EventLog(EventLog&&)                 = default;
    EventLog& operator=(const EventLog&) = default;
    EventLog& operator=(EventLog&&)      = default;
    virtual ~EventLog()                  = default;

    // What it kept, or nothing when it kept nothing (a first start, or a log of a later version).
    [[nodiscard]] virtual Result<std::optional<EventLogContents>> load(const Allocator& allocator) = 0;
    // Starts the log over with `epoch`, the events up to `floor` gone, and `lines`.
    [[nodiscard]] virtual Result<void> reset(
        std::string_view epoch, std::uint64_t floor, std::span<const String> lines)
        = 0;
    // Adds an event, the newest.
    [[nodiscard]] virtual Result<void> append(std::string_view line) = 0;
    // The server dropped the events up to `floor`: the log may too, when it likes.
    [[nodiscard]] virtual Result<void> trim(std::uint64_t floor) = 0;
};

// An event log in one blob: a first line `{"schema":1,"epoch":…,"floor":…}`, then one event per line,
// appended. A last line cut short by a crash is dropped (and the blob healed); the blob is rewritten
// without the events that were trimmed once `slack` of them piled up.
class DurableEventLog final : public EventLog
{
  public:
    explicit DurableEventLog(BlobStore& blobs, std::string_view name = "events", std::size_t slack = 1000,
        const Allocator& allocator = {});

    [[nodiscard]] Result<std::optional<EventLogContents>> load(const Allocator& allocator) override;
    [[nodiscard]] Result<void> reset(
        std::string_view epoch, std::uint64_t floor, std::span<const String> lines) override;
    [[nodiscard]] Result<void> append(std::string_view line) override;
    [[nodiscard]] Result<void> trim(std::uint64_t floor) override;

    // What the last load found.
    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    [[nodiscard]] Result<void> compact(std::uint64_t floor);
    [[nodiscard]] Result<void> write_whole(
        std::string_view epoch, std::uint64_t floor, std::span<const std::string_view> lines);

    Allocator allocator_;
    BlobStore* blobs_;
    String name_;
    std::size_t slack_;
    std::mutex mutex_;
    DurableState state_  = DurableState::nothing;
    std::size_t trimmed_ = 0;
    bool torn_           = false; // an append failed, and may have left part of a line
    std::size_t size_    = 0; // the blob's bytes, as far as this object knows
    std::uint64_t floor_ = 0; // the highest floor trimmed to
    String epoch_;
    String extras_; // the header's keys this version does not know, as members of an object
};

} // namespace lantern
