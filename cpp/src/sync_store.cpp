// MemorySyncStore (sync_store.hpp): sync data held in memory.
#include <lantern/sync_store.hpp>

#include <algorithm>
#include <array>
#include <optional>
#include <ranges>
#include <vector>

#include <lantern/encoding.hpp>

namespace lantern
{

namespace
{

constexpr std::size_t generation_bytes = 9;

} // namespace

MemorySyncStore::MemorySyncStore(
    RandomSource& random, std::uint32_t item_limit, std::int64_t retention, const Allocator& allocator)
    : allocator_(allocator)
    , random_(&random)
    , limit_(item_limit)
    , retention_(retention)
    , accounts_(allocator)
{
}

Result<String> MemorySyncStore::fresh_generation()
{
    std::array<std::uint8_t, generation_bytes> raw {};
    if (auto filled = random_->fill(raw); !filled)
        return std::unexpected(filled.error());
    String out("g_", allocator_);
    base64url_encode(raw, out);
    return out;
}

Result<MemorySyncStore::Account*> MemorySyncStore::account(std::string_view user)
{
    const String key(user, allocator_);
    const auto found = accounts_.find(key);
    if (found != accounts_.end())
        return &found->second;
    Account recalled(allocator_);
    auto kept = recall(user, recalled);
    if (!kept)
        return std::unexpected(kept.error());
    if (*kept)
    {
        const auto at = accounts_.try_emplace(key, std::move(recalled)).first;
        return &at->second;
    }
    auto generation = fresh_generation();
    if (!generation)
        return std::unexpected(generation.error());
    const auto at         = accounts_.try_emplace(key).first;
    at->second.generation = std::move(*generation);
    // A client that has seen the generation must see it again after a restart
    if (auto saved = changed(user, &at->second); !saved)
        return std::unexpected(saved.error());
    return &at->second;
}

void MemorySyncStore::purge(Collection& collection, std::int64_t now) const
{
    for (auto at = collection.items.begin(); at != collection.items.end();)
    {
        const SyncItem& item = at->second.item;
        if (item.deleted.value_or(false) && at->second.at + retention_ < now)
        {
            collection.floor = std::max<std::uint64_t>(collection.floor, item.rev.value_or(0));
            at               = collection.items.erase(at);
        }
        else
        {
            ++at;
        }
    }
}

Result<SyncOverview> MemorySyncStore::overview(
    std::string_view user, std::int64_t now, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto held = account(user);
    if (!held)
        return std::unexpected(held.error());
    Account* const mine = *held;
    SyncOverview out(allocator);
    out.generation.assign(mine->generation);
    for (auto& [name, collection] : mine->collections)
    {
        purge(collection, now);
        SyncCollectionInfo info(allocator);
        info.name.assign(name);
        info.rev = collection.rev;
        for (const auto& [key, kept] : collection.items)
        {
            if (!kept.item.deleted.value_or(false))
                ++info.items;
        }
        out.collections.push_back(std::move(info));
    }
    return out;
}

Result<SyncSnapshot> MemorySyncStore::read(
    std::string_view user, std::string_view collection, std::int64_t now, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto held = account(user);
    if (!held)
        return std::unexpected(held.error());
    Account* const mine = *held;
    SyncSnapshot out(allocator);
    out.generation.assign(mine->generation);
    const auto found = mine->collections.find(String(collection, allocator_));
    if (found == mine->collections.end())
        return out;
    purge(found->second, now);
    out.rev   = found->second.rev;
    out.floor = found->second.floor;
    out.items.reserve(found->second.items.size());
    for (const auto& [key, kept] : found->second.items)
        out.items.emplace_back(kept.item);
    return out;
}

Result<void> MemorySyncStore::write(std::string_view user, std::string_view collection,
    std::span<const SyncItem> items, std::uint64_t rev, std::int64_t now)
{
    const std::scoped_lock lock(mutex_);
    const auto held = account(user);
    if (!held)
        return std::unexpected(held.error());
    Account* const mine = *held;
    const String name(collection, allocator_);
    const bool fresh               = !mine->collections.contains(name);
    Collection& kept               = mine->collections.try_emplace(name).first->second;
    const std::uint64_t rev_before = kept.rev;
    // What each key held, to put back if the store cannot keep the write: memory never runs ahead of storage
    struct Undo
    {
        String key;
        std::optional<Kept> before;
    };
    std::vector<Undo> undo;
    undo.reserve(items.size());
    for (const SyncItem& item : items)
    {
        const String key(item.key, allocator_);
        const auto found = kept.items.find(key);
        Undo entry { key, std::nullopt };
        if (found != kept.items.end())
            entry.before.emplace(found->second, allocator_);
        undo.push_back(std::move(entry));
        const auto slot   = kept.items.try_emplace(key).first;
        slot->second.item = SyncItem(item, allocator_);
        slot->second.at   = now;
    }
    kept.rev = std::max(kept.rev, rev);
    if (auto saved = changed(user, mine); !saved)
    {
        if (fresh)
        {
            mine->collections.erase(name);
        }
        else
        {
            for (Undo& entry : std::views::reverse(undo))
            {
                kept.items.erase(entry.key);
                if (entry.before)
                    kept.items.try_emplace(entry.key, std::move(*entry.before));
            }
            kept.rev = rev_before;
        }
        return std::unexpected(saved.error());
    }
    return {};
}

Result<String> MemorySyncStore::erase(
    std::string_view user, std::string_view collection, const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    const auto held = account(user);
    if (!held)
        return std::unexpected(held.error());
    Account* const mine = *held;
    auto generation     = fresh_generation();
    if (!generation)
        return std::unexpected(generation.error());
    // What goes is kept aside, to put back if the store cannot keep the change
    decltype(mine->collections) gone(allocator_);
    if (collection.empty())
        gone.swap(mine->collections);
    else
        gone.insert(mine->collections.extract(String(collection, allocator_)));
    String generation_before = std::move(mine->generation);
    mine->generation         = *generation;
    if (auto saved = changed(user, mine); !saved)
    {
        mine->generation = std::move(generation_before);
        mine->collections.merge(gone);
        return std::unexpected(saved.error());
    }
    return String(*generation, allocator);
}

Result<void> MemorySyncStore::forget(std::string_view user)
{
    const std::scoped_lock lock(mutex_);
    auto held = accounts_.extract(String(user, allocator_));
    if (auto saved = changed(user, nullptr); !saved)
    {
        if (!held.empty())
            accounts_.insert(std::move(held));
        return std::unexpected(saved.error());
    }
    return {};
}

} // namespace lantern
