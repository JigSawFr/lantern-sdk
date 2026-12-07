// The durable stores (durable_stores.hpp): the memory stores with a snapshot in a BlobStore.
#include <lantern/durable_stores.hpp>

#include <algorithm>
#include <array>
#include <limits>

#include <lantern/hkdf.hpp>

#include "persist_internal.hpp"

namespace lantern
{

namespace
{

using detail::ExtrasMap;

// The shape of a document read: Category::storage with what is wrong.
Error malformed(std::string_view what)
{
    String text("durable state: ");
    text.append(what);
    return Error::make(Category::storage, text);
}

const json::Value* field(const json::Value& object, std::string_view key) noexcept
{
    return object.is_object() ? object.find(key) : nullptr;
}

// A string member; `required` makes its absence an error.
Result<String> text_of(
    const json::Value& object, std::string_view key, bool required, const Allocator& allocator)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
    {
        if (required)
            return std::unexpected(malformed(key));
        return String(allocator);
    }
    if (!value->is_string())
        return std::unexpected(malformed(key));
    return String(value->text(), allocator);
}

Result<std::int64_t> integer_of(const json::Value& object, std::string_view key, std::int64_t fallback)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return fallback;
    const auto number = value->is_number() ? value->to_i64() : std::nullopt;
    if (!number)
        return std::unexpected(malformed(key));
    return *number;
}

Result<std::optional<std::int64_t>> optional_integer_of(const json::Value& object, std::string_view key)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return std::optional<std::int64_t> {};
    const auto number = value->is_number() ? value->to_i64() : std::nullopt;
    if (!number)
        return std::unexpected(malformed(key));
    return number;
}

Result<bool> flag_of(const json::Value& object, std::string_view key, bool fallback)
{
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return fallback;
    if (value->kind() != json::Kind::boolean)
        return std::unexpected(malformed(key));
    return value->boolean();
}

Result<Vector<String>> strings_of(const json::Value& object, std::string_view key, const Allocator& allocator)
{
    Vector<String> out(allocator);
    const json::Value* value = field(object, key);
    if (value == nullptr)
        return out;
    if (!value->is_array())
        return std::unexpected(malformed(key));
    for (const json::Value& item : value->items())
    {
        if (!item.is_string())
            return std::unexpected(malformed(key));
        out.emplace_back(item.text());
    }
    return out;
}

void write_strings(json::Writer& w, std::string_view key, const Vector<String>& values)
{
    w.key(key);
    w.begin_array();
    for (const String& value : values)
        w.string(value);
    w.end_array();
}

constexpr std::array<std::string_view, 4> cap_keys { "age", "system", "rating", "unrated" };

Result<std::optional<RatingCap>> cap_of(
    const json::Value& object, std::string_view path, ExtrasMap& extras, const Allocator& allocator)
{
    const json::Value* value = field(object, "rating_cap");
    if (value == nullptr)
        return std::optional<RatingCap> {};
    if (!value->is_object())
        return std::unexpected(malformed("rating_cap"));
    RatingCap cap(allocator);
    if (const json::Value* age = value->find("age"); age != nullptr)
    {
        const auto number = age->is_number() ? age->to_u64() : std::nullopt;
        if (!number)
            return std::unexpected(malformed("rating_cap.age"));
        cap.age = number;
    }
    auto system  = text_of(*value, "system", false, allocator);
    auto rating  = text_of(*value, "rating", false, allocator);
    auto unrated = text_of(*value, "unrated", false, allocator);
    if (!system || !rating || !unrated)
        return std::unexpected(malformed("rating_cap"));
    cap.system  = std::move(*system);
    cap.rating  = std::move(*rating);
    cap.unrated = std::move(*unrated);
    extras.keep(path, *value, cap_keys);
    return std::optional<RatingCap>(std::move(cap));
}

void write_cap(json::Writer& w, const RatingCap& cap, const ExtrasMap& extras, std::string_view path)
{
    w.key("rating_cap");
    w.begin_object();
    if (cap.age)
    {
        w.key("age");
        w.number(*cap.age);
    }
    if (!cap.system.empty())
    {
        w.key("system");
        w.string(cap.system);
    }
    if (!cap.rating.empty())
    {
        w.key("rating");
        w.string(cap.rating);
    }
    if (!cap.unrated.empty())
    {
        w.key("unrated");
        w.string(cap.unrated);
    }
    extras.write(w, path);
    w.end_object();
}

String path_of(std::string_view kind, std::string_view id, const Allocator& allocator)
{
    String out(kind, allocator);
    out.push_back(':');
    out.append(id);
    return out;
}

// The root of a document read: parsed, its schema checked. `DurableState::newer` for a later version's.
struct Opened
{
    DurableState found = DurableState::nothing;
    std::optional<json::Document> document;
};

Result<Opened> open_blob(
    BlobStore& blobs, std::string_view name, std::string_view what, const Allocator& allocator)
{
    Opened out;
    auto held = blobs.read(name, detail::blob_limit, allocator);
    if (!held)
        return std::unexpected(held.error());
    if (!*held)
        return out;
    auto document = detail::parse_blob(**held, what);
    if (!document)
        return std::unexpected(document.error());
    switch (detail::check_schema(document->root()))
    {
        case detail::SchemaCheck::bad:
            return std::unexpected(malformed(what));
        case detail::SchemaCheck::newer:
            out.found = DurableState::newer;
            return out;
        case detail::SchemaCheck::current:
            break;
    }
    out.found = DurableState::loaded;
    out.document.emplace(std::move(*document));
    return out;
}

constexpr std::array<std::string_view, 4> account_keys { "name", "scopes", "frozen", "created" };
constexpr std::array<std::string_view, 10> device_keys { "id", "user", "name", "scopes", "key", "created",
    "expires", "rating_cap", "invitation", "token_hash" };
constexpr std::array<std::string_view, 10> invitation_keys { "id", "code", "user", "scopes", "expires",
    "devices", "used", "rating_cap", "note", "created" };
constexpr std::array<std::string_view, 4> accounts_root { "schema", "accounts", "devices", "invitations" };
constexpr std::array<std::string_view, 2> requests_root { "schema", "requests" };
constexpr std::array<std::string_view, 9> request_keys { "id", "user", "platform", "title_id", "name",
    "status", "created", "updated", "reason" };

Result<void> refuse_newer(DurableState found)
{
    if (found == DurableState::newer)
        return fail(Category::storage, "durable state written by a later version is never written over");
    return {};
}

} // namespace

// The accounts.

DurableAccountStore::DurableAccountStore(
    BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings)
    : MemoryAccountStore(allocator, max_pairings)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableAccountStore::~DurableAccountStore() = default;

Result<std::unique_ptr<DurableAccountStore>> DurableAccountStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableAccountStore> store(new DurableAccountStore(blobs, name, allocator, max_pairings));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableAccountStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the accounts", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, accounts_root);

    const std::scoped_lock lock(mutex_);
    if (const json::Value* list = root.find("accounts"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("accounts"));
        for (const json::Value& item : list->items())
        {
            StoredAccount account(allocator_);
            auto name   = text_of(item, "name", true, allocator_);
            auto scopes = strings_of(item, "scopes", allocator_);
            auto frozen = flag_of(item, "frozen", false);
            auto made   = integer_of(item, "created", 0);
            if (!name || !scopes || !frozen || !made || !is_account_name(*name))
                return std::unexpected(malformed("an account"));
            account.name    = std::move(*name);
            account.scopes  = std::move(*scopes);
            account.frozen  = *frozen;
            account.created = *made;
            extras_->keep(path_of("account", account.name, allocator_), item, account_keys);
            accounts_.push_back(std::move(account));
        }
    }
    if (const json::Value* list = root.find("devices"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("devices"));
        for (const json::Value& item : list->items())
        {
            PairedDevice device(allocator_);
            auto id         = text_of(item, "id", true, allocator_);
            auto user       = text_of(item, "user", true, allocator_);
            auto name       = text_of(item, "name", false, allocator_);
            auto scopes     = strings_of(item, "scopes", allocator_);
            auto made       = integer_of(item, "created", 0);
            auto expires    = optional_integer_of(item, "expires");
            auto invitation = text_of(item, "invitation", false, allocator_);
            if (!id || !user || !name || !scopes || !made || !expires || !invitation)
                return std::unexpected(malformed("a device"));
            device.id         = std::move(*id);
            device.user       = std::move(*user);
            device.name       = std::move(*name);
            device.scopes     = std::move(*scopes);
            device.created    = *made;
            device.expires    = *expires;
            device.invitation = std::move(*invitation);
            const String path = path_of("device", device.id, allocator_);
            auto cap          = cap_of(item, path + "/cap", *extras_, allocator_);
            if (!cap)
                return std::unexpected(cap.error());
            device.rating_cap = std::move(*cap);
            if (const json::Value* key = item.find("key"); key != nullptr)
            {
                PublicKey bytes {};
                if (!key->is_string() || !detail::hex_decode(key->text(), bytes))
                    return std::unexpected(malformed("a device's key"));
                device.key = bytes;
            }
            const json::Value* hash_text = item.find("token_hash");
            Digest hash {};
            if (hash_text == nullptr || !hash_text->is_string()
                || !detail::hex_decode(hash_text->text(), hash))
                return std::unexpected(malformed("a device's token hash"));
            extras_->keep(path, item, device_keys);
            devices_.push_back(StoredDevice { std::move(device), hash });
        }
    }
    if (const json::Value* list = root.find("invitations"); list != nullptr)
    {
        if (!list->is_array())
            return std::unexpected(malformed("invitations"));
        for (const json::Value& item : list->items())
        {
            StoredInvitation invitation(allocator_);
            auto id      = text_of(item, "id", true, allocator_);
            auto code    = text_of(item, "code", true, allocator_);
            auto user    = text_of(item, "user", true, allocator_);
            auto scopes  = strings_of(item, "scopes", allocator_);
            auto expires = integer_of(item, "expires", 0);
            auto note    = text_of(item, "note", false, allocator_);
            auto made    = integer_of(item, "created", 0);
            auto devices = integer_of(item, "devices", 1);
            auto used    = integer_of(item, "used", 0);
            if (!id || !code || !user || !scopes || !expires || !note || !made || !devices || !used
                || *devices < 0 || *used < 0
                || std::cmp_greater(*devices, std::numeric_limits<std::uint32_t>::max())
                || std::cmp_greater(*used, std::numeric_limits<std::uint32_t>::max()))
                return std::unexpected(malformed("an invitation"));
            invitation.id      = std::move(*id);
            invitation.code    = std::move(*code);
            invitation.user    = std::move(*user);
            invitation.scopes  = std::move(*scopes);
            invitation.expires = *expires;
            invitation.note    = std::move(*note);
            invitation.created = *made;
            invitation.devices = static_cast<std::uint32_t>(*devices);
            invitation.used    = static_cast<std::uint32_t>(*used);
            const String path  = path_of("invitation", invitation.id, allocator_);
            auto cap           = cap_of(item, path + "/cap", *extras_, allocator_);
            if (!cap)
                return std::unexpected(cap.error());
            invitation.rating_cap = std::move(*cap);
            extras_->keep(path, item, invitation_keys);
            invitations_.push_back(std::move(invitation));
        }
    }
    return {};
}

Result<void> DurableAccountStore::changed()
{
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, "");
    w.key("accounts");
    w.begin_array();
    for (const StoredAccount& account : accounts_)
    {
        w.begin_object();
        w.key("name");
        w.string(account.name);
        write_strings(w, "scopes", account.scopes);
        w.key("frozen");
        w.boolean(account.frozen);
        w.key("created");
        w.number(account.created);
        extras_->write(w, path_of("account", account.name, allocator_));
        w.end_object();
    }
    w.end_array();
    w.key("devices");
    w.begin_array();
    for (const StoredDevice& stored : devices_)
    {
        const PairedDevice& device = stored.device;
        const String path          = path_of("device", device.id, allocator_);
        w.begin_object();
        w.key("id");
        w.string(device.id);
        w.key("user");
        w.string(device.user);
        w.key("name");
        w.string(device.name);
        write_strings(w, "scopes", device.scopes);
        if (device.key)
        {
            String hex(allocator_);
            detail::hex_encode(*device.key, hex);
            w.key("key");
            w.string(hex);
        }
        w.key("created");
        w.number(device.created);
        if (device.expires)
        {
            w.key("expires");
            w.number(*device.expires);
        }
        if (device.rating_cap)
            write_cap(w, *device.rating_cap, *extras_, path + "/cap");
        if (!device.invitation.empty())
        {
            w.key("invitation");
            w.string(device.invitation);
        }
        String hash(allocator_);
        detail::hex_encode(stored.token_hash, hash);
        w.key("token_hash");
        w.string(hash);
        extras_->write(w, path);
        w.end_object();
    }
    w.end_array();
    w.key("invitations");
    w.begin_array();
    for (const StoredInvitation& invitation : invitations_)
    {
        const String path = path_of("invitation", invitation.id, allocator_);
        w.begin_object();
        w.key("id");
        w.string(invitation.id);
        w.key("code");
        w.string(invitation.code);
        w.key("user");
        w.string(invitation.user);
        write_strings(w, "scopes", invitation.scopes);
        w.key("expires");
        w.number(invitation.expires);
        w.key("devices");
        w.number(static_cast<std::uint64_t>(invitation.devices));
        w.key("used");
        w.number(static_cast<std::uint64_t>(invitation.used));
        if (invitation.rating_cap)
            write_cap(w, *invitation.rating_cap, *extras_, path + "/cap");
        if (!invitation.note.empty())
        {
            w.key("note");
            w.string(invitation.note);
        }
        w.key("created");
        w.number(invitation.created);
        extras_->write(w, path);
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    // The invitations' codes were in it
    secure_wipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(text.data()), text.size()));
    if (saved && state_ == DurableState::nothing)
        state_ = DurableState::loaded;
    return saved;
}

// The requests.

DurableRequestStore::DurableRequestStore(BlobStore& blobs, std::string_view name, const Allocator& allocator)
    : MemoryRequestStore(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableRequestStore::~DurableRequestStore() = default;

Result<std::unique_ptr<DurableRequestStore>> DurableRequestStore::open(
    BlobStore& blobs, std::string_view name, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    std::unique_ptr<DurableRequestStore> store(new DurableRequestStore(blobs, name, allocator));
    if (auto loaded = store->load(); !loaded)
        return std::unexpected(loaded.error());
    return store;
}

Result<void> DurableRequestStore::load()
{
    auto opened = open_blob(*blobs_, name_, "the requests", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    state_ = opened->found;
    if (!opened->document)
        return {};
    const json::Value& root = opened->document->root();
    extras_->keep("", root, requests_root);
    const json::Value* list = root.find("requests");
    if (list == nullptr)
        return {};
    if (!list->is_array())
        return std::unexpected(malformed("requests"));
    const std::scoped_lock lock(mutex_);
    for (const json::Value& item : list->items())
    {
        StoredRequest request(allocator_);
        auto id       = text_of(item, "id", true, allocator_);
        auto user     = text_of(item, "user", true, allocator_);
        auto platform = text_of(item, "platform", true, allocator_);
        auto title_id = text_of(item, "title_id", true, allocator_);
        auto name     = text_of(item, "name", false, allocator_);
        auto status   = text_of(item, "status", true, allocator_);
        auto reason   = text_of(item, "reason", false, allocator_);
        auto made     = integer_of(item, "created", 0);
        auto updated  = integer_of(item, "updated", 0);
        if (!id || !user || !platform || !title_id || !name || !status || !reason || !made || !updated)
            return std::unexpected(malformed("a request"));
        request.id       = std::move(*id);
        request.user     = std::move(*user);
        request.platform = std::move(*platform);
        request.title_id = std::move(*title_id);
        request.name     = std::move(*name);
        request.status   = std::move(*status);
        request.reason   = std::move(*reason);
        request.created  = *made;
        request.updated  = *updated;
        extras_->keep(path_of("request", request.id, allocator_), item, request_keys);
        kept_.push_back(std::move(request));
    }
    return {};
}

Result<void> DurableRequestStore::changed()
{
    if (auto newer = refuse_newer(state_); !newer)
        return newer;
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, "");
    w.key("requests");
    w.begin_array();
    for (const StoredRequest& request : kept_)
    {
        w.begin_object();
        w.key("id");
        w.string(request.id);
        w.key("user");
        w.string(request.user);
        w.key("platform");
        w.string(request.platform);
        w.key("title_id");
        w.string(request.title_id);
        if (!request.name.empty())
        {
            w.key("name");
            w.string(request.name);
        }
        w.key("status");
        w.string(request.status);
        w.key("created");
        w.number(request.created);
        w.key("updated");
        w.number(request.updated);
        if (!request.reason.empty())
        {
            w.key("reason");
            w.string(request.reason);
        }
        extras_->write(w, path_of("request", request.id, allocator_));
        w.end_object();
    }
    w.end_array();
    w.end_object();
    auto saved = detail::write_blob(*blobs_, name_, text);
    if (saved && state_ == DurableState::nothing)
        state_ = DurableState::loaded;
    return saved;
}

// The sync data.

namespace
{

constexpr std::array<std::string_view, 3> sync_root { "schema", "generation", "collections" };
constexpr std::array<std::string_view, 3> collection_keys { "rev", "floor", "items" };
constexpr std::array<std::string_view, 6> item_keys { "key", "value", "deleted", "updated", "rev", "at" };

} // namespace

DurableSyncStore::DurableSyncStore(BlobStore& blobs, RandomSource& random, std::string_view name,
    std::uint32_t item_limit, std::int64_t retention, const Allocator& allocator)
    : MemorySyncStore(random, item_limit, retention, allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , newer_(allocator)
    , extras_(std::make_unique<ExtrasMap>(allocator))
{
}

DurableSyncStore::~DurableSyncStore() = default;

Result<std::unique_ptr<DurableSyncStore>> DurableSyncStore::open(BlobStore& blobs, RandomSource& random,
    std::string_view name, std::uint32_t item_limit, std::int64_t retention, const Allocator& allocator)
{
    // The longest account name (64) after the prefix and a dot must still be a blob's name
    if (!is_blob_name(name) || name.size() + 1 + 64 > 96)
        return fail(Category::usage, "not a blob's prefix");
    return std::unique_ptr<DurableSyncStore>(
        new DurableSyncStore(blobs, random, name, item_limit, retention, allocator));
}

String DurableSyncStore::blob_of(std::string_view user) const
{
    String out(name_);
    out.push_back('.');
    out.append(user);
    return out;
}

bool DurableSyncStore::newer(std::string_view user) const
{
    const std::scoped_lock lock(state_mutex_);
    return newer_.contains(user);
}

Result<bool> DurableSyncStore::recall(std::string_view user, Account& into)
{
    const String blob = blob_of(user);
    auto opened       = open_blob(*blobs_, blob, "an account's sync data", allocator_);
    if (!opened)
        return std::unexpected(opened.error());
    {
        const std::scoped_lock lock(state_mutex_);
        if (opened->found == DurableState::newer)
            newer_.emplace(user);
        else
            newer_.erase(String(user, allocator_));
    }
    if (!opened->document)
        return false;
    const json::Value& root = opened->document->root();
    const String account    = String(user, allocator_);
    extras_->forget(account);
    extras_->keep(account, root, sync_root);
    auto generation = text_of(root, "generation", true, allocator_);
    if (!generation || generation->empty())
        return std::unexpected(malformed("a sync generation"));
    into.generation                = std::move(*generation);
    const json::Value* collections = root.find("collections");
    if (collections == nullptr)
        return true;
    if (!collections->is_object())
        return std::unexpected(malformed("collections"));
    for (const json::Member& member : collections->members())
    {
        const json::Value& value = member.value;
        if (!value.is_object())
            return std::unexpected(malformed("a collection"));
        const String where = account + "/c:" + String(member.key, allocator_);
        Collection collection(allocator_);
        const json::Value* rev_value   = field(value, "rev");
        const json::Value* floor_value = field(value, "floor");
        const auto rev = rev_value != nullptr && rev_value->is_number() ? rev_value->to_u64() : std::nullopt;
        const auto floor
            = floor_value != nullptr && floor_value->is_number() ? floor_value->to_u64() : std::nullopt;
        if (!rev || !floor)
            return std::unexpected(malformed("a collection's revision"));
        collection.rev   = *rev;
        collection.floor = *floor;
        extras_->keep(where, value, collection_keys);
        const json::Value* items = value.find("items");
        if (items != nullptr)
        {
            if (!items->is_array())
                return std::unexpected(malformed("items"));
            for (const json::Value& entry : items->items())
            {
                Kept kept(allocator_);
                auto key     = text_of(entry, "key", true, allocator_);
                auto content = text_of(entry, "value", false, allocator_);
                auto updated = text_of(entry, "updated", false, allocator_);
                auto deleted = field(entry, "deleted") != nullptr ? flag_of(entry, "deleted", false)
                                                                  : Result<bool>(false);
                auto at      = integer_of(entry, "at", 0);
                if (!key || !content || !updated || !deleted || !at)
                    return std::unexpected(malformed("an item"));
                kept.item.key     = *key;
                kept.item.value   = std::move(*content);
                kept.item.updated = std::move(*updated);
                if (field(entry, "deleted") != nullptr)
                    kept.item.deleted = *deleted;
                if (const json::Value* item_rev = entry.find("rev"); item_rev != nullptr)
                {
                    const auto number = item_rev->is_number() ? item_rev->to_u64() : std::nullopt;
                    if (!number)
                        return std::unexpected(malformed("an item's revision"));
                    kept.item.rev = number;
                }
                kept.at = *at;
                extras_->keep(where + "/i:" + *key, entry, item_keys);
                collection.items.insert_or_assign(*key, std::move(kept));
            }
        }
        into.collections.insert_or_assign(String(member.key, allocator_), std::move(collection));
    }
    return true;
}

Result<void> DurableSyncStore::changed(std::string_view user, const Account* mine)
{
    const String blob = blob_of(user);
    if (newer(user))
        return fail(Category::storage, "durable state written by a later version is never written over");
    if (mine == nullptr)
    {
        extras_->forget(String(user, allocator_));
        return blobs_->remove(blob);
    }
    const String account = String(user, allocator_);
    String text(allocator_);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    extras_->write(w, account);
    w.key("generation");
    w.string(mine->generation);
    w.key("collections");
    w.begin_object();
    // In name order, so that the same data is the same bytes
    Vector<const std::pair<const String, Collection>*> ordered(allocator_);
    for (const auto& entry : mine->collections)
        ordered.push_back(&entry);
    std::ranges::sort(ordered, [](const auto* a, const auto* b) { return a->first < b->first; });
    for (const auto* entry : ordered)
    {
        const String where = account + "/c:" + entry->first;
        w.key(entry->first);
        w.begin_object();
        w.key("rev");
        w.number(entry->second.rev);
        w.key("floor");
        w.number(entry->second.floor);
        extras_->write(w, where);
        Vector<const Kept*> items(allocator_);
        for (const auto& item : entry->second.items)
            items.push_back(&item.second);
        std::ranges::sort(items, [](const Kept* a, const Kept* b) { return a->item.key < b->item.key; });
        w.key("items");
        w.begin_array();
        for (const Kept* kept : items)
        {
            w.begin_object();
            w.key("key");
            w.string(kept->item.key);
            w.key("value");
            w.string(kept->item.value);
            if (kept->item.deleted)
            {
                w.key("deleted");
                w.boolean(*kept->item.deleted);
            }
            w.key("updated");
            w.string(kept->item.updated);
            if (kept->item.rev)
            {
                w.key("rev");
                w.number(*kept->item.rev);
            }
            w.key("at");
            w.number(kept->at);
            extras_->write(w, where + "/i:" + kept->item.key);
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.end_object();
    w.end_object();
    return detail::write_blob(*blobs_, blob, text);
}

} // namespace lantern
