// The server's sync data (§ 20): the C++ SyncStore (cpp/include/lantern/sync_store.hpp) over the app's
// callbacks, or the library's own in memory.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace lantern_c;

// What the store's callbacks put into: each value is copied at once. Which of the three is set says what the
// callback is asked for: an overview, a collection, or the generation alone (an erasure).
struct lantern_sync_sink
{
    lantern::String* generation     = nullptr;
    lantern::SyncOverview* overview = nullptr;
    lantern::SyncSnapshot* snapshot = nullptr;
};

namespace
{

using lantern::Allocator;
using lantern::String;

// What a store that answers with no limit given offers (SPEC.md § 13).
constexpr std::uint32_t default_limit = 10000;
constexpr std::uint32_t most_limit    = 100000;

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackSyncStore final : public lantern::SyncStore, public CallbackHolder<lantern_sync_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] std::uint32_t item_limit() const noexcept override
    {
        const std::uint32_t given = callbacks().item_limit;
        return given == 0 ? default_limit : given;
    }

    [[nodiscard]] lantern::Result<lantern::SyncOverview> overview(
        std::string_view user, std::int64_t now, const Allocator& allocator) override
    {
        lantern::SyncOverview found(allocator);
        lantern_sync_sink sink { &found.generation, &found, nullptr };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().overview(callbacks().user, view(given), now, &sink, &error);
        if (auto failed = problem(status, error, "the overview"))
            return std::unexpected(*failed);
        if (found.generation.empty())
            return std::unexpected(missing_generation());
        return found;
    }

    [[nodiscard]] lantern::Result<lantern::SyncSnapshot> read(std::string_view user,
        std::string_view collection, std::int64_t now, const Allocator& allocator) override
    {
        lantern::SyncSnapshot found(allocator);
        lantern_sync_sink sink { &found.generation, nullptr, &found };
        const String given_user       = terminated(user);
        const String given_collection = terminated(collection);
        lantern_error error           = fresh_error();
        const lantern_status status   = callbacks().read(
            callbacks().user, view(given_user), view(given_collection), now, &sink, &error);
        if (auto failed = problem(status, error, "a collection"))
            return std::unexpected(*failed);
        if (found.generation.empty())
            return std::unexpected(missing_generation());
        return found;
    }

    [[nodiscard]] lantern::Result<void> write(std::string_view user, std::string_view collection,
        std::span<const lantern::SyncItem> items, std::uint64_t rev, std::int64_t now) override
    {
        std::vector<lantern_stored_sync_item> given_items;
        given_items.reserve(items.size());
        for (const lantern::SyncItem& item : items)
        {
            lantern_stored_sync_item one {};
            one.struct_size = sizeof(one);
            one.key         = item.key.c_str();
            one.value       = item.value.c_str();
            one.deleted     = item.deleted.value_or(false);
            one.updated     = item.updated.c_str();
            one.rev         = item.rev.value_or(0);
            given_items.push_back(one);
        }
        const String given_user       = terminated(user);
        const String given_collection = terminated(collection);
        lantern_error error           = fresh_error();
        const lantern_status status   = callbacks().write(callbacks().user, view(given_user),
              view(given_collection), given_items.data(), given_items.size(), rev, now, &error);
        if (auto failed = problem(status, error, "keeping items"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<String> erase(
        std::string_view user, std::string_view collection, const Allocator& allocator) override
    {
        String generation(allocator);
        lantern_sync_sink sink { &generation, nullptr, nullptr };
        const String given_user       = terminated(user);
        const String given_collection = terminated(collection);
        lantern_error error           = fresh_error();
        const lantern_status status
            = callbacks().erase(callbacks().user, view(given_user), view(given_collection), &sink, &error);
        if (auto failed = problem(status, error, "erasing sync data"))
            return std::unexpected(*failed);
        if (generation.empty())
            return std::unexpected(missing_generation());
        return generation;
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "erasing an account's sync data"))
            return std::unexpected(*failed);
        return {};
    }

  private:
    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    static lantern::Error missing_generation()
    {
        return lantern::Error::make(
            lantern::Category::storage, "the app's sync store answered without the account's generation");
    }

    // What a callback that failed made of it (the request becomes a 500), or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's sync store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_sync_callbacks& c) noexcept
{
    return c.overview != nullptr && c.read != nullptr && c.write != nullptr && c.erase != nullptr
        && c.forget != nullptr && c.item_limit <= most_limit;
}

// A store from `impl`, a box of its own
template <class Impl> lantern_sync_store* give_store(Resource* resource, Impl* impl)
{
    return box_new<lantern_sync_store>(resource,
        lantern_sync_store { impl, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); } });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_sync_sink_set_generation(lantern_sync_sink* sink, lantern_str generation)
{
    if (sink == nullptr || sink->generation == nullptr || generation.size == 0 || generation.data == nullptr)
        return LANTERN_ERROR_USAGE;
    sink->generation->assign(generation.data, generation.size);
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_sync_sink_add_collection(
    lantern_sync_sink* sink, lantern_str name, uint64_t rev, uint64_t items)
{
    if (sink == nullptr || sink->overview == nullptr || name.size == 0 || name.data == nullptr)
        return LANTERN_ERROR_USAGE;
    lantern::SyncCollectionInfo info(sink->overview->collections.get_allocator());
    info.name.assign(name.data, name.size);
    info.rev   = rev;
    info.items = items;
    sink->overview->collections.push_back(std::move(info));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_sync_sink_set_rev(lantern_sync_sink* sink, uint64_t rev, uint64_t floor)
{
    if (sink == nullptr || sink->snapshot == nullptr)
        return LANTERN_ERROR_USAGE;
    sink->snapshot->rev   = rev;
    sink->snapshot->floor = floor;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_sync_sink_add_item(
    lantern_sync_sink* sink, const lantern_stored_sync_item* item)
{
    if (sink == nullptr || sink->snapshot == nullptr || item == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_stored_sync_item given = copy_struct(item);
    if (text(given.key).empty() || text(given.updated).empty())
        return LANTERN_ERROR_USAGE;
    lantern::SyncItem out(sink->snapshot->items.get_allocator());
    out.key.assign(text(given.key));
    out.value.assign(text(given.value));
    if (given.deleted)
        out.deleted = true;
    out.updated.assign(text(given.updated));
    out.rev = given.rev;
    sink->snapshot->items.push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_sync_store_create(const lantern_sync_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_sync_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL, or item_limit is more than 100000");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackSyncStore>(resource.get(), resource.get(), copy);
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API lantern_status lantern_sync_store_create_memory(lantern_random* random, uint32_t item_limit,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (random == nullptr)
        return usage(error, "random is NULL");
    if (item_limit > most_limit)
        return usage(error, "item_limit is 1 to 100000 (0: 10000)");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemorySyncStore>(resource.get(), *random,
        item_limit == 0 ? default_limit : item_limit, lantern::sync_tombstone_days * 86400,
        Allocator(resource.get()));
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API void lantern_sync_store_free(lantern_sync_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}

// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
