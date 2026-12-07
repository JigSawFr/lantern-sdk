// What a durable blob holds, any bytes: the event journal, the accounts, the requests, an account's sync
// data and the server's secret (a first byte names which) are read, kept or refused, never a crash. A blob
// that was read and then written to reads back; one that a later version wrote (`schema` above ours) stays as
// it was.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <lantern/lantern.hpp>

namespace
{

constexpr std::int64_t start = 1'793'000'000;

class FixedRandom final : public lantern::RandomSource
{
  public:
    lantern::Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (auto& byte : out)
            byte = static_cast<std::uint8_t>(0x40U + (next_++ & 0x3FU));
        return {};
    }

  private:
    std::uint32_t next_ = 0;
};

// A property that fails stops the run, with the line, for the input to be kept
#define check(expr)                                                                                          \
    do                                                                                                       \
    {                                                                                                        \
        if (!(expr))                                                                                         \
        {                                                                                                    \
            std::fprintf(stderr, "property failed: %s (line %d)\n", #expr, __LINE__);                        \
            __builtin_trap();                                                                                \
        }                                                                                                    \
    } while (false)

// The `q` of an event line, and nothing for a line that has none
std::optional<std::uint64_t> seq_of(std::string_view line)
{
    const auto document = lantern::json::parse(line);
    if (!document || !document->root().is_object())
        return std::nullopt;
    const lantern::json::Value* q = document->root().find("q");
    if (q == nullptr || !q->is_number())
        return std::nullopt;
    return q->to_u64();
}

void journal(std::string_view bytes)
{
    lantern::MemoryBlobStore blobs;
    if (!blobs.write("events", bytes))
        return;
    lantern::DurableEventLog log(blobs, "events", 2);
    const auto first = log.load({});
    if (!first)
        return;
    const bool newer = log.state() == lantern::DurableState::newer;
    if (first->has_value())
    {
        const auto& kept = **first;
        // A journal that is read keeps its lines in order, none of them empty
        for (const auto& line : kept.lines)
            check(!line.empty());
    }
    // Whatever was there, an event is added and the journal trimmed; what a later version wrote is left alone
    const std::string before(bytes);
    // The next two events, numbered after the last one the journal holds
    std::uint64_t top = 0;
    if (first->has_value())
    {
        top = (*first)->floor;
        for (const auto& line : (*first)->lines)
            top = std::max(top, seq_of(line).value_or(0));
    }
    const std::string one = "{\"q\":" + std::to_string(top + 1) + "}";
    const std::string two = "{\"q\":" + std::to_string(top + 2) + "}";
    const bool added      = log.append(one).has_value();
    (void)log.append(two);
    (void)log.trim(first->has_value() ? (*first)->floor + 1 : 1);
    if (newer)
    {
        const auto kept = blobs.read("events", bytes.size() + 4096, {});
        check(kept && kept->has_value() && std::string_view(**kept) == before);
        return;
    }
    lantern::DurableEventLog again(blobs, "events", 2);
    const auto second = again.load({});
    if (second && added && second->has_value())
        check(!(*second)->lines.empty() && std::string_view((*second)->lines.back()) == two);
    // Starting over keeps what it is given
    const std::array<lantern::String, 2> lines { lantern::String("{\"q\":8}"), lantern::String("{\"q\":9}") };
    if (again.reset("epoch-x", 7, lines))
    {
        lantern::DurableEventLog third(blobs, "events", 2);
        const auto reread = third.load({});
        check(reread && reread->has_value() && (*reread)->epoch == "epoch-x" && (*reread)->floor == 7
            && (*reread)->lines.size() == 2);
    }
}

void accounts(std::string_view bytes)
{
    lantern::MemoryBlobStore blobs;
    if (!blobs.write("accounts", bytes))
        return;
    auto store = lantern::DurableAccountStore::open(blobs, "accounts");
    if (!store)
        return;
    (void)(*store)->accounts({});
    (void)(*store)->all_devices("alice", start, {});
    (void)(*store)->invitations(start, {});
    (void)(*store)->waiting_pairings(start, {});
    (void)(*store)->account("alice", {});
    // A change writes the blob again, and what it kept is read back
    const bool added = (*store)->add_account("fuzz-user", {}).has_value();
    auto again       = lantern::DurableAccountStore::open(blobs, "accounts");
    if (again && added)
    {
        const auto found = (*again)->account("fuzz-user", {});
        check(found && found->has_value());
    }
}

void requests(std::string_view bytes)
{
    lantern::MemoryBlobStore blobs;
    if (!blobs.write("requests", bytes))
        return;
    auto store = lantern::DurableRequestStore::open(blobs, "requests");
    if (!store)
        return;
    (void)(*store)->requests("alice", {});
    lantern::StoredRequest request;
    request.id       = "r_fuzz";
    request.user     = "alice";
    request.platform = "switch";
    request.title_id = "0100AA0000010000";
    request.status   = "open";
    (void)(*store)->add(request);
    (void)(*store)->set_status("r_fuzz", "done", "", 1);
    auto again = lantern::DurableRequestStore::open(blobs, "requests");
    (void)again;
}

void sync(std::string_view bytes)
{
    lantern::MemoryBlobStore blobs;
    if (!blobs.write("sync.alice", bytes))
        return;
    FixedRandom random;
    auto store = lantern::DurableSyncStore::open(blobs, random, "sync");
    if (!store)
        return;
    (void)(*store)->overview("alice", 1'793'000'000, {});
    (void)(*store)->read("alice", "wishes", 1'793'000'000, {});
    (void)(*store)->newer("alice");
    lantern::SyncItem item;
    item.key = "switch/0100AA0000010000";
    item.value
        = "{\"platform\":\"switch\",\"title_id\":\"0100AA0000010000\",\"added\":\"2026-10-01T10:00:00Z\"}";
    item.updated = "2026-10-01T10:00:00.000Z";
    item.rev     = 1;
    (void)(*store)->write("alice", "wishes", std::span<const lantern::SyncItem>(&item, 1), 1, 1'793'000'000);
    (void)(*store)->read("alice", "wishes", 1'793'000'000, {});
    (void)(*store)->erase("alice", "", {});
}

void secret(std::string_view bytes)
{
    lantern::MemoryBlobStore blobs;
    if (!blobs.write("secret", bytes))
        return;
    FixedRandom random;
    const auto first = lantern::durable_secret(blobs, "secret", random);
    if (!first)
        return;
    // Asked again, the same secret, whether or not it could be kept
    if (first->kept)
    {
        const auto again = lantern::durable_secret(blobs, "secret", random);
        check(again && again->secret == first->secret);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    // The first byte names the blob (a read of any of them takes a fair share of memory: one a run)
    if (size == 0)
        return 0;
    const std::string_view bytes(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 5U)
    {
        case 0:
            journal(bytes);
            break;
        case 1:
            accounts(bytes);
            break;
        case 2:
            requests(bytes);
            break;
        case 3:
            sync(bytes);
            break;
        default:
            secret(bytes);
            break;
    }
    return 0;
}
