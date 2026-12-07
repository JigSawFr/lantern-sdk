// Durable state (include/lantern/persist.hpp, durable_stores.hpp): the blobs, the stores that keep accounts,
// requests and sync data across a restart, the event log and the secret, and a server that restarts over
// them: its cursors answer again, its event ids resume, its requests are settled. A restart here is a
// second set of objects over the same blobs; nothing touches a disk (the POSIX folder has a test of its
// own in the integration tests).
#include <doctest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lantern/lantern.hpp>

using namespace lantern;

namespace
{

constexpr std::string_view uid    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
constexpr std::int64_t start      = 1'793'000'000;
constexpr std::string_view base   = "/api/lantern/v1";
constexpr std::string_view root   = "et_root-0123456789abcdef0123456789abcdef";
constexpr std::string_view lea    = "et_lea-0123456789abcdef0123456789abcdef";
constexpr std::string_view gentle = "0100AA0000010000";
constexpr std::string_view second = "0100AB0000010000";
constexpr std::string_view absent = "0100CC0000030000"; // not in the library at first
constexpr std::string_view unseen = "0100DD0000040000"; // never in it

// Random bytes that differ from one run to the next, as /dev/urandom's do: a run is named by its seed.
class SeededRandom final : public RandomSource
{
  public:
    explicit SeededRandom(std::string seed)
        : seed_(std::move(seed))
    {
    }
    Result<void> fill(std::span<std::uint8_t> out) override
    {
        for (std::size_t at = 0; at < out.size(); at += 32)
        {
            const std::string text = "persist-test-random:" + seed_ + ":" + std::to_string(counter_++);
            const Digest block     = Sha256::of(std::string_view(text));
            for (std::size_t i = 0; i < 32 && at + i < out.size(); ++i)
                out[at + i] = block[i];
        }
        return {};
    }

  private:
    std::string seed_;
    std::uint64_t counter_ = 0;
};

class FakeClock final : public Clock
{
  public:
    std::int64_t now = start;
    std::int64_t unix_seconds() override { return now; }
};

std::vector<std::byte> bytes(std::string_view text)
{
    const auto view = std::as_bytes(std::span(text.data(), text.size()));
    return { view.begin(), view.end() };
}

std::string blob_text(MemoryBlobStore& blobs, std::string_view name)
{
    auto held = blobs.read(name, 1U << 27U, Allocator {});
    REQUIRE(held);
    REQUIRE(held->has_value());
    return std::string(**held);
}

bool has_blob(MemoryBlobStore& blobs, std::string_view name)
{
    auto held = blobs.read(name, 1U << 27U, Allocator {});
    REQUIRE(held);
    return held->has_value();
}

Digest hash_of(std::string_view token)
{
    return Sha256::of(token);
}

} // namespace

TEST_CASE("blobs: a name is a plain file name, and the memory blobs keep, append, remove and fail on demand")
{
    CHECK(is_blob_name("accounts"));
    CHECK(is_blob_name("sync.lea_1-2"));
    CHECK_FALSE(is_blob_name(""));
    CHECK_FALSE(is_blob_name(".hidden"));
    CHECK_FALSE(is_blob_name("../x"));
    CHECK_FALSE(is_blob_name("a/b"));
    CHECK_FALSE(is_blob_name("a b"));
    CHECK_FALSE(is_blob_name(std::string(97, 'a')));

    MemoryBlobStore blobs;
    CHECK_FALSE(blobs.read("one", 100, Allocator {})->has_value());
    REQUIRE(blobs.write("one", "abc"));
    REQUIRE(blobs.append("one", "def"));
    REQUIRE(blobs.append("two", "x"));
    CHECK(blob_text(blobs, "one") == "abcdef");
    CHECK(blobs.read("one", 5, Allocator {}).error().category() == Category::limit);
    CHECK(blobs.names(Allocator {}).size() == 2);
    REQUIRE(blobs.remove("one"));
    REQUIRE(blobs.remove("one"));
    CHECK_FALSE(has_blob(blobs, "one"));
    CHECK(blobs.write("../one", "x").error().category() == Category::usage);

    blobs.set_failing(true);
    CHECK(blobs.write("three", "x").error().category() == Category::storage);
    CHECK(blobs.append("two", "y").error().category() == Category::storage);
    CHECK(blobs.remove("two").error().category() == Category::storage);
    blobs.set_failing(false);
    CHECK(blob_text(blobs, "two") == "x");
}

TEST_CASE("secret: drawn once, then the same, and never written over when a later version wrote it")
{
    MemoryBlobStore blobs;
    SeededRandom first("a");
    const auto made = durable_secret(blobs, "secret", first);
    REQUIRE(made);
    CHECK(made->kept);
    SeededRandom other("b");
    const auto again = durable_secret(blobs, "secret", other);
    REQUIRE(again);
    CHECK(again->kept);
    CHECK(again->secret == made->secret);
    CHECK(blob_text(blobs, "secret").contains(R"("schema":1)"));

    // A later version's document: not read, not written over; this run draws a secret of its own
    MemoryBlobStore later;
    REQUIRE(later.write("secret", R"({"schema":2,"secret":"x"})"));
    const auto fresh = durable_secret(later, "secret", first);
    REQUIRE(fresh);
    CHECK_FALSE(fresh->kept);
    CHECK(blob_text(later, "secret") == R"({"schema":2,"secret":"x"})");

    // Not one of ours: refused rather than replaced
    MemoryBlobStore odd;
    REQUIRE(odd.write("secret", "not json"));
    CHECK(durable_secret(odd, "secret", first).error().category() == Category::storage);
}

TEST_CASE("accounts: accounts, devices and invitations come back after a restart, pairings do not")
{
    MemoryBlobStore blobs;
    constexpr std::array<std::string_view, 2> scopes { "library", "requests" };
    constexpr std::string_view invitation_code = "MZ7Q-4KHP-XW2N-8TRD";
    {
        auto opened = DurableAccountStore::open(blobs);
        REQUIRE(opened);
        DurableAccountStore& store = **opened;
        CHECK(store.state() == DurableState::nothing);
        REQUIRE(store.add_account("lea", scopes, false, start));
        REQUIRE(store.add_account("kim", scopes, true, start + 1));
        PublicKey key {};
        key[0]  = 7;
        key[31] = 9;
        RatingCap cap;
        cap.age    = 12;
        cap.system = "PEGI";
        REQUIRE(store.add_token(lea, "lea", "Lea's console", scopes, key, start, start + 3600));
        PairedDevice capped;
        capped.id         = "d_0000000000000001";
        capped.user       = "kim";
        capped.name       = "A tablet";
        capped.scopes     = ordered_scopes(scopes, Allocator {});
        capped.created    = start + 5;
        capped.rating_cap = cap;
        REQUIRE(store.add_device(capped, hash_of("kim-token")));
        StoredInvitation invitation;
        invitation.id         = "i_one";
        invitation.code       = invitation_code;
        invitation.user       = "lea";
        invitation.scopes     = ordered_scopes(scopes, Allocator {});
        invitation.expires    = start + 86400;
        invitation.devices    = 3;
        invitation.rating_cap = cap;
        invitation.note       = "for the kids";
        invitation.created    = start + 6;
        REQUIRE(store.add_invitation(invitation));
        PendingPairing pairing;
        pairing.poll    = "poll-secret";
        pairing.id      = "pr_1";
        pairing.code    = "KQ4M-7TXD";
        pairing.expires = start + 600;
        REQUIRE(store.add_pairing(pairing, start));
        REQUIRE(store.redeem_invitation(invitation_code, start + 7, Allocator {}));
    }
    // The token is kept as its hash, never as itself
    const std::string text = blob_text(blobs, "accounts");
    CHECK_FALSE(text.contains(lea));
    CHECK_FALSE(text.contains("kim-token"));
    CHECK_FALSE(text.contains("poll-secret"));

    auto reopened = DurableAccountStore::open(blobs);
    REQUIRE(reopened);
    DurableAccountStore& store = **reopened;
    CHECK(store.state() == DurableState::loaded);
    const auto accounts = store.accounts(Allocator {});
    REQUIRE(accounts);
    REQUIRE(accounts->size() == 2);
    CHECK((*accounts)[0].name == "kim");
    CHECK((*accounts)[0].frozen);
    CHECK((*accounts)[1].created == start);
    CHECK((*accounts)[1].scopes.size() == 2);

    const auto device = store.device_of(hash_of(lea), start, Allocator {});
    REQUIRE(device);
    REQUIRE(device->has_value());
    CHECK((*device)->user == "lea");
    CHECK((*device)->name == "Lea's console");
    REQUIRE((*device)->key);
    CHECK((*(*device)->key)[0] == 7);
    CHECK((*(*device)->key)[31] == 9);
    CHECK((*device)->expires == start + 3600);
    CHECK_FALSE(store.device_of(hash_of(lea), start + 3600, Allocator {})->has_value());
    const auto capped = store.device_of(hash_of("kim-token"), start, Allocator {});
    REQUIRE(capped);
    REQUIRE(capped->has_value());
    REQUIRE((*capped)->rating_cap);
    CHECK((*capped)->rating_cap->age == 12);
    CHECK((*capped)->rating_cap->system == "PEGI");

    const auto invitations = store.invitations(start, Allocator {});
    REQUIRE(invitations);
    REQUIRE(invitations->size() == 1);
    CHECK((*invitations)[0].code == invitation_code);
    CHECK((*invitations)[0].used == 1);
    CHECK((*invitations)[0].devices == 3);
    CHECK((*invitations)[0].note == "for the kids");
    REQUIRE((*invitations)[0].rating_cap);

    // A pairing lives minutes and holds a token on its way: a restart cuts it
    CHECK_FALSE(store.pairing("poll-secret", start, Allocator {})->has_value());

    // Revoking, freezing and deleting are kept too
    REQUIRE(store.revoke_device((*device)->id));
    REQUIRE(store.set_frozen("lea", true));
    REQUIRE(store.delete_account("kim"));
    REQUIRE(store.revoke_invitation("i_one"));
    auto last = DurableAccountStore::open(blobs);
    REQUIRE(last);
    CHECK_FALSE((*last)->device_of(hash_of(lea), start, Allocator {})->has_value());
    CHECK_FALSE((*last)->device_of(hash_of("kim-token"), start, Allocator {})->has_value());
    const auto left = (*last)->accounts(Allocator {});
    REQUIRE(left);
    REQUIRE(left->size() == 1);
    CHECK((*left)[0].frozen);
    CHECK((*last)->invitations(start, Allocator {})->empty());
}

TEST_CASE("accounts: what a later version added is kept, what it wrote is not written over, what is broken "
          "is refused")
{
    constexpr std::array<std::string_view, 1> scopes { "library" };
    // A document with keys this version does not know, at every level
    MemoryBlobStore blobs;
    REQUIRE(blobs.write("accounts",
        R"({"schema":1,"future":{"a":[1,2]},"accounts":[{"name":"lea","scopes":["library"],"created":5,"mood":"calm"}],)"
        R"("devices":[{"id":"d_1","user":"lea","token_hash":")"
            + std::string(64, 'a') + R"(","created":1,"trust":3,"rating_cap":{"age":7,"extra":true}}]})"));
    auto opened = DurableAccountStore::open(blobs);
    REQUIRE(opened);
    CHECK((*opened)->state() == DurableState::loaded);
    REQUIRE((*opened)->add_account("kim", scopes, false, start));
    const std::string text = blob_text(blobs, "accounts");
    CHECK(text.contains(R"("future":{"a":[1,2]})"));
    CHECK(text.contains(R"("mood":"calm")"));
    CHECK(text.contains(R"("trust":3)"));
    CHECK(text.contains(R"("extra":true)"));
    CHECK(text.contains(R"("name":"kim")"));

    // A later schema: treated as absent, never written over
    MemoryBlobStore later;
    const std::string newer = R"({"schema":2,"accounts":[{"name":"lea"}]})";
    REQUIRE(later.write("accounts", newer));
    auto absent_store = DurableAccountStore::open(later);
    REQUIRE(absent_store);
    CHECK((*absent_store)->state() == DurableState::newer);
    CHECK((*absent_store)->accounts(Allocator {})->empty());
    CHECK((*absent_store)->add_account("kim", scopes, false, start).error().category() == Category::storage);
    CHECK(blob_text(later, "accounts") == newer);

    // Not a document of ours: refused at open, and left as it is
    MemoryBlobStore odd;
    REQUIRE(odd.write("accounts", "[1,2]"));
    CHECK(DurableAccountStore::open(odd).error().category() == Category::storage);
    REQUIRE(odd.write("accounts", R"({"schema":1,"devices":[{"id":"d_1"}]})"));
    CHECK(DurableAccountStore::open(odd).error().category() == Category::storage);
    CHECK(blob_text(odd, "accounts") == R"({"schema":1,"devices":[{"id":"d_1"}]})");
    CHECK(DurableAccountStore::open(odd, "no/slash").error().category() == Category::usage);
}

TEST_CASE("accounts: a save that fails fails the call, and the next save writes it all")
{
    MemoryBlobStore blobs;
    constexpr std::array<std::string_view, 1> scopes { "library" };
    auto opened = DurableAccountStore::open(blobs);
    REQUIRE(opened);
    DurableAccountStore& store = **opened;
    blobs.set_failing(true);
    CHECK(store.add_account("lea", scopes, false, start).error().category() == Category::storage);
    // Made in memory all the same
    CHECK((*store.account("lea", Allocator {})).has_value());
    blobs.set_failing(false);
    REQUIRE(store.add_account("kim", scopes, false, start));
    auto again = DurableAccountStore::open(blobs);
    REQUIRE(again);
    CHECK((*again)->accounts(Allocator {})->size() == 2);
}

TEST_CASE("accounts: a revocation whose save failed is written by the next call, not forgotten")
{
    MemoryBlobStore blobs;
    constexpr std::array<std::string_view, 1> scopes { "library" };
    auto opened = DurableAccountStore::open(blobs);
    REQUIRE(opened);
    DurableAccountStore& store = **opened;
    REQUIRE(store.add_account("lea", scopes, false, start));
    REQUIRE(store.add_account("kim", scopes, false, start));
    PairedDevice device;
    device.id      = "d_0000000000000002";
    device.user    = "lea";
    device.name    = "A tablet";
    device.scopes  = ordered_scopes(scopes, Allocator {});
    device.created = start;
    REQUIRE(store.add_device(device, hash_of("lea-token")));
    StoredInvitation invitation;
    invitation.id      = "i_two";
    invitation.code    = "MZ7Q-4KHP-XW2N-8TRD";
    invitation.user    = "lea";
    invitation.scopes  = ordered_scopes(scopes, Allocator {});
    invitation.expires = start + 86400;
    invitation.devices = 1;
    invitation.created = start;
    REQUIRE(store.add_invitation(invitation));

    // The save fails: the call fails, and the retry, which finds nothing left to revoke, still writes
    blobs.set_failing(true);
    CHECK(store.revoke_device("d_0000000000000002").error().category() == Category::storage);
    blobs.set_failing(false);
    CHECK(*store.revoke_device("d_0000000000000002") == false);
    {
        auto again = DurableAccountStore::open(blobs);
        REQUIRE(again);
        CHECK((*again)->devices("lea", start, Allocator {})->empty());
    }

    blobs.set_failing(true);
    CHECK(store.revoke_invitation("i_two").error().category() == Category::storage);
    blobs.set_failing(false);
    CHECK(*store.revoke_invitation("i_two") == false);
    {
        auto again = DurableAccountStore::open(blobs);
        REQUIRE(again);
        CHECK((*again)->invitations(start, Allocator {})->empty());
    }

    blobs.set_failing(true);
    CHECK(store.delete_account("kim").error().category() == Category::storage);
    blobs.set_failing(false);
    CHECK(*store.delete_account("kim") == false);
    auto last = DurableAccountStore::open(blobs);
    REQUIRE(last);
    CHECK_FALSE((*(*last)->account("kim", Allocator {})).has_value());
}

namespace
{
// Blobs that keep half of an append and then fail, as a full disk does
class TornAppends final : public BlobStore
{
  public:
    MemoryBlobStore inner;
    bool tear = false;

    Result<std::optional<String>> read(
        std::string_view name, std::size_t max_bytes, const Allocator& allocator) override
    {
        return inner.read(name, max_bytes, allocator);
    }
    Result<void> write(std::string_view name, std::string_view bytes) override
    {
        return inner.write(name, bytes);
    }
    Result<void> append(std::string_view name, std::string_view bytes) override
    {
        if (!tear)
            return inner.append(name, bytes);
        (void)inner.append(name, bytes.substr(0, bytes.size() / 2));
        return fail(Category::storage, "disk full");
    }
    Result<void> remove(std::string_view name) override { return inner.remove(name); }
};
} // namespace

TEST_CASE("event log: an append that failed after a partial write is cut off, not glued to the next line")
{
    TornAppends blobs;
    DurableEventLog log(blobs, "events", 1000);
    REQUIRE(log.reset("epoch1", 0, {}));
    REQUIRE(log.append(R"({"q":1,"event":"a"})"));
    blobs.tear = true;
    CHECK_FALSE(log.append(R"({"q":2,"event":"b"})"));
    blobs.tear = false;
    REQUIRE(log.append(R"({"q":3,"event":"c"})"));
    REQUIRE(log.append(R"({"q":4,"event":"d"})"));
    DurableEventLog reader(blobs);
    const auto contents = reader.load(Allocator {});
    REQUIRE(contents);
    REQUIRE(contents->has_value());
    REQUIRE((*contents)->lines.size() == 3);
    CHECK((*contents)->lines[0] == R"({"q":1,"event":"a"})");
    CHECK((*contents)->lines[1] == R"({"q":3,"event":"c"})");
    CHECK((*contents)->lines[2] == R"({"q":4,"event":"d"})");
}

TEST_CASE("requests: every request, its status and its removals come back after a restart")
{
    MemoryBlobStore blobs;
    const auto request_of = [](std::string_view id, std::string_view user, std::string_view title)
    {
        StoredRequest request;
        request.id       = id;
        request.user     = user;
        request.platform = "switch";
        request.title_id = title;
        request.name     = "A game";
        request.status   = "open";
        request.created  = start;
        request.updated  = start;
        return request;
    };
    {
        auto opened = DurableRequestStore::open(blobs);
        REQUIRE(opened);
        DurableRequestStore& store = **opened;
        REQUIRE(store.add(request_of("r_1", "lea", gentle)));
        REQUIRE(store.add(request_of("r_2", "lea", second)));
        REQUIRE(store.add(request_of("r_3", "kim", absent)));
        REQUIRE(*store.set_status("r_1", "declined", "Too scary", start + 9));
        REQUIRE(store.remove("lea", "r_2", Allocator {})->has_value());
        REQUIRE(store.forget("nobody"));
    }
    auto reopened = DurableRequestStore::open(blobs);
    REQUIRE(reopened);
    CHECK((*reopened)->state() == DurableState::loaded);
    const auto all = (*reopened)->requests({}, Allocator {});
    REQUIRE(all);
    REQUIRE(all->size() == 2);
    CHECK((*all)[0].id == "r_1");
    CHECK((*all)[0].status == "declined");
    CHECK((*all)[0].reason == "Too scary");
    CHECK((*all)[0].updated == start + 9);
    CHECK((*all)[0].name == "A game");
    CHECK((*all)[1].user == "kim");
    REQUIRE((*reopened)->forget("kim"));
    auto last = DurableRequestStore::open(blobs);
    REQUIRE(last);
    CHECK((*last)->requests({}, Allocator {})->size() == 1);

    // Keys of a later version stay; a later schema is not written over
    REQUIRE(blobs.write("requests",
        R"({"schema":1,"later":true,"requests":[{"id":"r_9","user":"lea","platform":"switch","title_id":"x","status":"open","hint":"h"}]})"));
    auto kept = DurableRequestStore::open(blobs);
    REQUIRE(kept);
    REQUIRE((*kept)->add(request_of("r_10", "kim", gentle)));
    const std::string text = blob_text(blobs, "requests");
    CHECK(text.contains(R"("later":true)"));
    CHECK(text.contains(R"("hint":"h")"));
    REQUIRE(blobs.write("requests", R"({"schema":3,"requests":[]})"));
    auto newer = DurableRequestStore::open(blobs);
    REQUIRE(newer);
    CHECK((*newer)->state() == DurableState::newer);
    CHECK((*newer)->add(request_of("r_11", "kim", gentle)).error().category() == Category::storage);
    CHECK(blob_text(blobs, "requests") == R"({"schema":3,"requests":[]})");
}

TEST_CASE(
    "sync: an account's generation, collections and deletions come back, each account from its own blob")
{
    MemoryBlobStore blobs;
    SeededRandom first("first");
    const auto item_of = [](std::string_view key, std::string_view value, std::uint64_t rev, bool deleted)
    {
        SyncItem item;
        item.key     = key;
        item.value   = value;
        item.updated = "2026-12-04T10:00:00Z";
        item.rev     = rev;
        if (deleted)
            item.deleted = true;
        return item;
    };
    String generation;
    {
        auto opened = DurableSyncStore::open(blobs, first);
        REQUIRE(opened);
        DurableSyncStore& store = **opened;
        const auto overview     = store.overview("lea", start, Allocator {});
        REQUIRE(overview);
        generation = overview->generation;
        const std::array<SyncItem, 2> items { item_of("a", R"({"x":1})", 1, false),
            item_of("b", "{}", 2, true) };
        REQUIRE(store.write("lea", "wishes", items, 2, start));
        const std::array<SyncItem, 1> other { item_of("c", "{}", 1, false) };
        REQUIRE(store.write("kim", "wishes", other, 1, start));
    }
    CHECK(has_blob(blobs, "sync.lea"));
    CHECK(has_blob(blobs, "sync.kim"));

    // Another run, other random bytes: what was said stays said
    SeededRandom second_run("second");
    auto reopened = DurableSyncStore::open(blobs, second_run);
    REQUIRE(reopened);
    DurableSyncStore& store = **reopened;
    const auto overview     = store.overview("lea", start, Allocator {});
    REQUIRE(overview);
    CHECK(overview->generation == generation);
    REQUIRE(overview->collections.size() == 1);
    CHECK(overview->collections[0].rev == 2);
    CHECK(overview->collections[0].items == 1);
    const auto read = store.read("lea", "wishes", start, Allocator {});
    REQUIRE(read);
    REQUIRE(read->items.size() == 2);
    bool found_deleted = false;
    for (const SyncItem& item : read->items)
    {
        if (item.key == "b")
        {
            found_deleted = item.deleted.value_or(false);
            CHECK(item.rev == 2);
        }
        else
        {
            CHECK(item.value == R"({"x":1})");
        }
    }
    CHECK(found_deleted);

    // An account never seen gets its generation kept at once: a client that read it reads it again
    const auto fresh = store.overview("new", start, Allocator {});
    REQUIRE(fresh);
    CHECK(has_blob(blobs, "sync.new"));
    SeededRandom third("third");
    auto last = DurableSyncStore::open(blobs, third);
    REQUIRE(last);
    CHECK((*last)->overview("new", start, Allocator {})->generation == fresh->generation);

    // Erasing gives a new generation, which is kept; forgetting removes the blob
    const auto erased = (*last)->erase("lea", "", Allocator {});
    REQUIRE(erased);
    CHECK(*erased != generation);
    REQUIRE((*last)->forget("kim"));
    CHECK_FALSE(has_blob(blobs, "sync.kim"));
    SeededRandom fourth("fourth");
    auto after = DurableSyncStore::open(blobs, fourth);
    REQUIRE(after);
    CHECK((*after)->overview("lea", start, Allocator {})->generation == *erased);
    CHECK((*after)->overview("lea", start, Allocator {})->collections.empty());

    // Keys of a later version stay, a later schema is not written over, and a failing blob fails the write
    REQUIRE(blobs.write("sync.kim",
        R"({"schema":1,"generation":"g_x","later":1,"collections":{"wishes":{"rev":1,"floor":0,"cx":1,"items":[{"key":"k","value":"{}","updated":"u","ix":2,"rev":1,"at":5}]}}})"));
    REQUIRE(blobs.write("sync.future", R"({"schema":9,"generation":"g_y"})"));
    SeededRandom fifth("fifth");
    auto kept = DurableSyncStore::open(blobs, fifth);
    REQUIRE(kept);
    const std::array<SyncItem, 1> more { item_of("m", "{}", 2, false) };
    REQUIRE((*kept)->write("kim", "wishes", more, 2, start));
    const std::string text = blob_text(blobs, "sync.kim");
    CHECK(text.contains(R"("later":1)"));
    CHECK(text.contains(R"("cx":1)"));
    CHECK(text.contains(R"("ix":2)"));
    CHECK((*kept)->write("future", "wishes", more, 2, start).error().category() == Category::storage);
    CHECK((*kept)->newer("future"));
    CHECK(blob_text(blobs, "sync.future") == R"({"schema":9,"generation":"g_y"})");
    blobs.set_failing(true);
    CHECK((*kept)->write("kim", "wishes", more, 3, start).error().category() == Category::storage);

    // A write the store could not keep leaves no trace in memory: the same read before and after
    const std::array<SyncItem, 2> lost { item_of("m", R"({"lost":1})", 3, false),
        item_of("z", "{}", 3, false) };
    const auto before = (*kept)->read("kim", "wishes", start, Allocator {});
    REQUIRE(before);
    CHECK((*kept)->write("kim", "wishes", lost, 3, start).error().category() == Category::storage);
    CHECK((*kept)->write("kim", "novel", lost, 3, start).error().category() == Category::storage);
    const auto unchanged = (*kept)->read("kim", "wishes", start, Allocator {});
    REQUIRE(unchanged);
    CHECK(unchanged->rev == before->rev);
    CHECK(unchanged->items.size() == before->items.size());
    for (const SyncItem& item : unchanged->items)
    {
        CHECK(item.key != "z");
        CHECK(item.value.find("lost") == std::string::npos);
    }
    CHECK((*kept)->overview("kim", start, Allocator {})->collections.size() == 1);
    CHECK((*kept)->erase("kim", "", Allocator {}).error().category() == Category::storage);
    CHECK((*kept)->overview("kim", start, Allocator {})->collections.size() == 1);
    CHECK((*kept)->forget("kim").error().category() == Category::storage);
    CHECK((*kept)->overview("kim", start, Allocator {})->generation == before->generation);
}

TEST_CASE(
    "event log: kept in order, healed after a cut, compacted when trimmed, never written over when later")
{
    MemoryBlobStore blobs;
    DurableEventLog log(blobs, "events", 2);
    CHECK_FALSE(log.load(Allocator {})->has_value());
    REQUIRE(log.reset("epoch1", 0, {}));
    REQUIRE(log.append(R"({"q":1,"event":"a"})"));
    REQUIRE(log.append(R"({"q":2,"event":"b"})"));
    REQUIRE(log.append(R"({"q":3,"event":"c"})"));
    {
        DurableEventLog reader(blobs);
        const auto contents = reader.load(Allocator {});
        REQUIRE(contents);
        REQUIRE(contents->has_value());
        CHECK((*contents)->epoch == "epoch1");
        CHECK((*contents)->floor == 0);
        REQUIRE((*contents)->lines.size() == 3);
        CHECK((*contents)->lines[2] == R"({"q":3,"event":"c"})");
    }

    // A crash cut the last line: it goes, and the blob is healed so that the next append is whole
    REQUIRE(blobs.append("events", R"({"q":4,"eve)"));
    DurableEventLog healing(blobs);
    const auto healed = healing.load(Allocator {});
    REQUIRE(healed);
    REQUIRE((*healed)->lines.size() == 3);
    REQUIRE(healing.append(R"({"q":4,"event":"d"})"));
    const std::string text = blob_text(blobs, "events");
    CHECK(text.ends_with("{\"q\":4,\"event\":\"d\"}\n"));
    CHECK_FALSE(text.contains("eve)"));

    // Trimming twice reaches the slack: the events up to the floor leave the blob
    REQUIRE(log.trim(1));
    REQUIRE(log.trim(2));
    DurableEventLog compact(blobs);
    const auto short_log = compact.load(Allocator {});
    REQUIRE(short_log);
    CHECK((*short_log)->floor == 2);
    REQUIRE((*short_log)->lines.size() == 2);
    CHECK((*short_log)->lines[0] == R"({"q":3,"event":"c"})");

    // Lines out of order are not trusted, nor what follows them
    REQUIRE(blobs.write("events",
        "{\"schema\":1,\"epoch\":\"e\",\"floor\":0,\"more\":true}\n{\"q\":1}\n{\"q\":1}\n{\"q\":2}\n"));
    DurableEventLog odd(blobs);
    const auto trimmed = odd.load(Allocator {});
    REQUIRE(trimmed);
    CHECK((*trimmed)->lines.size() == 1);
    CHECK(blob_text(blobs, "events").contains(R"("more":true)"));

    // A log of a later version: absent, and not written over
    const std::string newer = "{\"schema\":2,\"epoch\":\"e\",\"floor\":0}\n{\"q\":1}\n";
    REQUIRE(blobs.write("events", newer));
    DurableEventLog later(blobs);
    CHECK_FALSE(later.load(Allocator {})->has_value());
    CHECK(later.state() == DurableState::newer);
    CHECK(later.append("{}").error().category() == Category::storage);
    CHECK(later.reset("x", 0, {}).error().category() == Category::storage);
    CHECK(blob_text(blobs, "events") == newer);

    // Not a log of ours
    REQUIRE(blobs.write("events", "garbage\n"));
    DurableEventLog broken(blobs);
    CHECK(broken.load(Allocator {}).error().category() == Category::storage);
}

constexpr std::size_t blob_limit = std::size_t { 64 } * 1024 * 1024; // persist_internal.hpp

TEST_CASE("event log: a journal beyond what a reader takes is dropped, and one near it is compacted")
{
    const std::size_t line_bytes = 1024 * 1024;
    const std::string pad(line_bytes - 32, 'x');
    const auto line
        = [&](std::size_t seq) { return "{\"q\":" + std::to_string(seq) + ",\"p\":\"" + pad + "\"}"; };

    // Too large to load: not an error that stops every start, but a journal that starts over
    {
        MemoryBlobStore blobs;
        std::string big = "{\"schema\":1,\"epoch\":\"e\",\"floor\":0}\n";
        big.append(blob_limit + 1, 'a');
        REQUIRE(blobs.write("events", big));
        DurableEventLog log(blobs);
        const auto loaded = log.load(Allocator {});
        REQUIRE(loaded);
        CHECK_FALSE(loaded->has_value());
        REQUIRE(log.reset("fresh", 0, {}));
        CHECK(blob_text(blobs, "events").size() < 100);
    }
    // Appending near the limit compacts up to the floor trimmed to, and refuses what still does not fit
    {
        MemoryBlobStore blobs;
        DurableEventLog log(blobs, "events", 1000);
        REQUIRE(log.reset("e", 0, {}));
        std::size_t seq = 0;
        while (blob_text(blobs, "events").size() + line_bytes < blob_limit)
            REQUIRE(log.append(line(++seq)));
        CHECK(log.append(line(seq + 1)).error().category() == Category::limit);
        REQUIRE(log.trim(seq - 4));
        REQUIRE(log.append(line(seq + 1)));
        DurableEventLog reader(blobs);
        const auto loaded = reader.load(Allocator {});
        REQUIRE(loaded);
        REQUIRE(loaded->has_value());
        CHECK((*loaded)->floor == seq - 4);
        CHECK((*loaded)->lines.size() == 5);
    }
}

namespace
{

// One run of a server over blobs that outlive it: stores, secret, event log, library and server, made in the
// order an app makes them.
struct Run
{
    MemoryBlobStore& blobs;
    SeededRandom random;
    FakeClock clock;
    MemoryLibrary library { "/api/lantern" };
    std::unique_ptr<DurableAccountStore> accounts;
    std::unique_ptr<DurableRequestStore> requests;
    std::unique_ptr<DurableSyncStore> sync;
    DurableEventLog log;
    ServerOptions options;
    std::optional<Server> server;

    // `journal`: where the event log is kept, when it is not with the rest
    Run(MemoryBlobStore& store, std::string seed, std::uint32_t kept = 10000,
        MemoryBlobStore* journal = nullptr)
        : blobs(store)
        , random(std::move(seed))
        , log(journal != nullptr ? *journal : store)
    {
        constexpr std::array<std::string_view, 4> all { "library", "saves", "requests", "admin" };
        constexpr std::array<std::string_view, 3> member { "library", "saves", "requests" };
        auto opened_accounts = DurableAccountStore::open(blobs);
        auto opened_requests = DurableRequestStore::open(blobs);
        auto opened_sync     = DurableSyncStore::open(blobs, random);
        REQUIRE(opened_accounts);
        REQUIRE(opened_requests);
        REQUIRE(opened_sync);
        accounts = std::move(*opened_accounts);
        requests = std::move(*opened_requests);
        sync     = std::move(*opened_sync);
        // The accounts are made the first time only
        if (accounts->state() != DurableState::loaded)
        {
            REQUIRE(accounts->add_account("root", all, false, start));
            REQUIRE(accounts->add_account("lea", member, false, start));
            REQUIRE(accounts->add_token(root, "root", "Root's console", all, std::nullopt, start));
            REQUIRE(accounts->add_token(lea, "lea", "Lea's console", member, std::nullopt, start));
        }
        REQUIRE(library.keep_journal());
        add_app(gentle, "Gentle");
        add_app(second, "Second");
        const auto secret = durable_secret(blobs, "secret", random);
        REQUIRE(secret);
        options.uid           = uid;
        options.name          = "Test shelf";
        options.scheme        = "http";
        options.accounts      = accounts.get();
        options.requests      = requests.get();
        options.sync          = sync.get();
        options.secret        = secret->secret;
        options.events        = true;
        options.events_kept   = kept;
        options.event_log     = &log;
        options.event_streams = 8;
        remake();
    }

    void add_app(std::string_view id, std::string_view name)
    {
        AppDraft draft;
        draft.platform     = "switch";
        draft.title_id     = id;
        draft.app_id       = id;
        draft.type         = "base";
        draft.version_code = 1;
        draft.name         = name;
        draft.format       = "nsp";
        REQUIRE(library.add_app(draft, bytes(name)));
    }

    void remake()
    {
        server.reset();
        auto made = Server::create(library, options, random, clock);
        REQUIRE(made);
        server.emplace(std::move(*made));
    }

    [[nodiscard]] ServerResponse go(std::string method, std::string route, std::string body = {},
        std::string_view token = root, std::vector<std::pair<std::string, std::string>> extra = {}) const
    {
        const std::string target = std::string(base) + route;
        const auto parsed        = parse_target(target);
        REQUIRE(parsed);
        std::vector<QueryParam> query;
        for (const auto& [name, value] : parsed->query)
            query.push_back({ name, value });
        std::vector<std::pair<std::string, std::string>> pairs = std::move(extra);
        pairs.emplace_back("Host", "shelf.example.org");
        pairs.emplace_back("Lantern-Platform", "switch");
        pairs.emplace_back("Authorization", "Bearer " + std::string(token));
        if (!body.empty())
            pairs.emplace_back("Content-Type", "application/json");
        std::vector<Header> headers;
        for (const auto& [name, value] : pairs)
            headers.push_back({ name, value });
        ServerRequest request;
        request.method  = std::move(method);
        request.path    = parsed->path;
        request.query   = query;
        request.headers = headers;
        request.body    = std::as_bytes(std::span(body.data(), body.size()));
        request.scheme  = "http";
        request.target  = target;
        request.remote  = "192.0.2.10";
        return server->handle(request);
    }

    [[nodiscard]] ServerResponse ask(std::string_view title) const
    {
        return go("POST", "/requests", R"({"schema":1,"title_id":")" + std::string(title) + "\"}", lea);
    }
};

std::string text_after(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\":\"";
    const std::size_t at     = json.find(needle);
    if (at == std::string_view::npos)
        return {};
    const std::size_t from = at + needle.size();
    return std::string(json.substr(from, json.find('"', from) - from));
}

std::string id_before(std::string_view stream, std::string_view marker)
{
    const std::size_t at = stream.find(marker);
    REQUIRE(at != std::string_view::npos);
    const std::size_t id = stream.rfind("id: ", at);
    REQUIRE(id != std::string_view::npos);
    return std::string(stream.substr(id + 4, stream.find('\n', id) - id - 4));
}

std::string stepped(EventStream& stream, std::uint64_t now_ms)
{
    String out;
    (void)stream.step(now_ms, out);
    return std::string(out);
}

} // namespace

TEST_CASE("restart: a cursor the server gave answers again once its secret is kept, and not without it")
{
    MemoryBlobStore blobs;
    std::string cursor;
    {
        Run first(blobs, "first");
        const ServerResponse page = first.go("GET", "/apps?page_size=1");
        REQUIRE(page.status == 200);
        cursor = text_after(page.body, "next");
        REQUIRE_FALSE(cursor.empty());
    }
    Run again(blobs, "second");
    const ServerResponse next = again.go("GET", "/apps?page_size=1&cursor=" + cursor);
    CHECK(next.status == 200);
    CHECK(next.body.contains(R"("items":[{)"));

    // Without the secret kept, the new server never gave it
    ServerOptions plain = again.options;
    plain.secret.reset();
    auto stranger = Server::create(again.library, plain, again.random, again.clock);
    REQUIRE(stranger);
    again.server.emplace(std::move(*stranger));
    CHECK(again.go("GET", "/apps?page_size=1&cursor=" + cursor).status == 400);
}

TEST_CASE(
    "restart: an event id resumes after the restart, with the events it missed and those before the stop")
{
    MemoryBlobStore blobs;
    std::string ready_id;
    std::string before_id;
    {
        Run first(blobs, "first");
        const ServerResponse opened = first.go("GET", "/events");
        REQUIRE(opened.status == 200);
        REQUIRE(opened.stream != nullptr);
        ready_id = id_before(stepped(*opened.stream, 0), "event: ready");
        REQUIRE(first.ask(absent).status == 201);
        const std::string seen = stepped(*opened.stream, 10);
        before_id              = id_before(seen, "event: request");
        REQUIRE(first.ask(gentle).status == 201);
    }
    Run again(blobs, "second");
    // An event the new run records comes after the others
    REQUIRE(again.ask(second).status == 201);

    const ServerResponse from_start = again.go("GET", "/events", {}, root, { { "Last-Event-ID", ready_id } });
    REQUIRE(from_start.status == 200);
    const std::string all = stepped(*from_start.stream, 0);
    CHECK(all.contains(absent));
    CHECK(all.contains(gentle));
    CHECK(all.contains(second));
    CHECK(all.find(absent) < all.find(gentle));
    CHECK(all.find(gentle) < all.find(second));

    const ServerResponse from_first
        = again.go("GET", "/events", {}, root, { { "Last-Event-ID", before_id } });
    REQUIRE(from_first.status == 200);
    const std::string rest = stepped(*from_first.stream, 0);
    CHECK_FALSE(rest.contains(absent));
    CHECK(rest.contains(gentle));
    CHECK(rest.contains(second));

    // The long poll takes the same id; the library's own journal began again with its restart (a
    // MemoryLibrary keeps none across one), so what `changes` says of the library is a 410: read it all again
    CHECK(again.go("GET", "/changes?since=" + ready_id + "&wait=0").status == 410);

    // A server with another secret never gave it
    MemoryBlobStore empty;
    Run other(empty, "other");
    CHECK(other.go("GET", "/events", {}, root, { { "Last-Event-ID", ready_id } }).status == 400);
}

TEST_CASE("restart: the journal is kept to its limit, and an id the log lost with the crash is a 410")
{
    MemoryBlobStore blobs;
    std::string old_id;
    {
        Run first(blobs, "first", 2);
        const ServerResponse opened = first.go("GET", "/events");
        old_id                      = id_before(stepped(*opened.stream, 0), "event: ready");
        for (const std::string_view title : { gentle, second, absent })
            REQUIRE(first.ask(title).status == 201);
    }
    Run again(blobs, "second", 2);
    CHECK(again.go("GET", "/events", {}, root, { { "Last-Event-ID", old_id } }).status == 410);
    // The newest ids are still good
    const ServerResponse now = again.go("GET", "/events");
    REQUIRE(now.status == 200);
}

TEST_CASE("restart: an id the log lost with a crash is a 410, not a 400")
{
    MemoryBlobStore state;
    MemoryBlobStore journal;
    std::string kept_id;
    std::string lost_id;
    {
        Run first(state, "first", 10000, &journal);
        REQUIRE(first.ask(absent).status == 201);
        const ServerResponse opened = first.go("GET", "/events");
        REQUIRE(opened.stream != nullptr);
        kept_id = id_before(stepped(*opened.stream, 0), "event: ready");
        // The next event reaches the stream, but not the log
        journal.set_failing(true);
        REQUIRE(first.ask(unseen).status == 201);
        journal.set_failing(false);
        lost_id = id_before(stepped(*opened.stream, 10), "event: request");
    }
    Run restarted(state, "second", 10000, &journal);
    CHECK(restarted.go("GET", "/events", {}, root, { { "Last-Event-ID", kept_id } }).status == 200);
    CHECK(restarted.go("GET", "/events", {}, root, { { "Last-Event-ID", lost_id } }).status == 410);
}

TEST_CASE("restart: the requests, and what the library gained meanwhile, are settled at the first request")
{
    MemoryBlobStore blobs;
    {
        Run first(blobs, "first");
        REQUIRE(first.ask(absent).status == 201);
        const ServerResponse mine = first.go("GET", "/requests", {}, lea);
        CHECK(mine.body.contains(R"("status":"open")"));
    }
    // The library gained the title while the server was down: its first request settles it
    {
        Run again(blobs, "second");
        again.add_app(absent, "Absent");
        again.remake();
        const ServerResponse mine = again.go("GET", "/requests", {}, lea);
        CHECK(mine.body.contains(R"("status":"done")"));
        CHECK_FALSE(mine.body.contains(R"("status":"open")"));
    }
    // And it stays done after another restart
    Run last(blobs, "third");
    CHECK(last.go("GET", "/requests", {}, lea).body.contains(R"("status":"done")"));
}

TEST_CASE("settle: by itself after a change the library tells of, or by hand when the option is off")
{
    MemoryBlobStore blobs;
    Run f(blobs, "first");
    REQUIRE(f.ask(absent).status == 201);
    CHECK(f.go("GET", "/requests", {}, lea).body.contains(R"("status":"open")"));
    // The library tells the server (MemoryLibrary does): the next request settles
    f.add_app(absent, "Absent");
    CHECK(f.go("GET", "/requests", {}, lea).body.contains(R"("status":"done")"));
    CHECK(*f.server->settle_requests() == 0);

    // A library that does not tell: the app says so
    MemoryBlobStore other;
    Run manual(other, "second");
    REQUIRE(manual.ask(absent).status == 201);
    manual.options.settle_requests = false;
    manual.remake();
    manual.add_app(absent, "Absent");
    CHECK(manual.go("GET", "/requests", {}, lea).body.contains(R"("status":"open")"));
    const auto settled = manual.server->settle_requests();
    REQUIRE(settled);
    CHECK(*settled == 1);
}

namespace
{
// Blobs that refuse every write once told to, as a full disk does
class RefusingBlobs final : public BlobStore
{
  public:
    MemoryBlobStore inner;
    bool refuse = false;

    Result<std::optional<String>> read(
        std::string_view name, std::size_t max_bytes, const Allocator& allocator) override
    {
        return inner.read(name, max_bytes, allocator);
    }
    Result<void> write(std::string_view name, std::string_view bytes) override
    {
        if (refuse)
            return fail(Category::storage, "disk full");
        return inner.write(name, bytes);
    }
    Result<void> append(std::string_view name, std::string_view bytes) override
    {
        if (refuse)
            return fail(Category::storage, "disk full");
        return inner.append(name, bytes);
    }
    Result<void> remove(std::string_view name) override { return inner.remove(name); }
};
} // namespace

TEST_CASE("requests: a change that could not be saved is not kept in memory either")
{
    RefusingBlobs blobs;
    auto opened = DurableRequestStore::open(blobs);
    REQUIRE(opened);
    DurableRequestStore& store = **opened;
    const auto request_of      = [](std::string_view id, std::string_view user)
    {
        StoredRequest request;
        request.id       = id;
        request.user     = user;
        request.platform = "switch";
        request.title_id = "0100000000010000";
        request.name     = "A game";
        request.status   = "open";
        return request;
    };
    const auto count = [&] { return store.requests({}, Allocator {})->size(); };
    REQUIRE(store.add(request_of("r_1", "lea")));
    REQUIRE(store.add(request_of("r_2", "kim")));

    blobs.refuse = true;
    CHECK_FALSE(store.add(request_of("r_3", "lea")));
    CHECK(count() == 2);
    CHECK_FALSE(store.set_status("r_1", "declined", "No", 5));
    CHECK((*store.request("r_1", Allocator {}))->status == "open");
    CHECK((*store.request("r_1", Allocator {}))->reason.empty());
    CHECK_FALSE(store.remove("lea", "r_1", Allocator {}));
    CHECK(count() == 2);
    CHECK_FALSE(store.forget("kim"));
    CHECK(count() == 2);
    CHECK(store.remove("lea", "nobody", Allocator {})->has_value() == false);

    // What was kept on the disk is what comes back, and the changes made again are saved
    blobs.refuse = false;
    REQUIRE(store.add(request_of("r_3", "lea")));
    CHECK(count() == 3);
    auto reopened = DurableRequestStore::open(blobs.inner);
    REQUIRE(reopened);
    CHECK((*reopened)->requests({}, Allocator {})->size() == 3);
}

TEST_CASE("sync: an account that would not be read back is not written")
{
    MemoryBlobStore blobs;
    SeededRandom random("big");
    auto opened = DurableSyncStore::open(blobs, random);
    REQUIRE(opened);
    DurableSyncStore& store = **opened;
    const std::string big(std::size_t { 1 } << 20, 'x');
    SyncItem item;
    item.value          = big;
    item.updated        = "2026-12-04T10:00:00Z";
    std::size_t refused = 0;
    std::uint64_t rev   = 0;
    for (int i = 0; i < 70 && refused == 0; ++i)
    {
        item.key = "k" + std::to_string(i);
        item.rev = ++rev;
        const std::array<SyncItem, 1> items { item };
        const auto saved = store.write("lea", "wishes", items, rev, 1000);
        if (!saved)
        {
            ++refused;
            CHECK(saved.error().category() == Category::limit);
        }
    }
    CHECK(refused == 1);
    // What is on the disk is read again
    auto reopened = DurableSyncStore::open(blobs, random);
    REQUIRE(reopened);
    CHECK((*reopened)->overview("lea", 1000, Allocator {}).has_value());
}
