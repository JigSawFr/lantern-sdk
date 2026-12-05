// The server's save backups and resumable uploads (§ 9): the C++ SaveStore (cpp/include/lantern/saves.hpp)
// over the app's callbacks, or the library's own in memory.
#include "callbacks.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

using namespace lantern_c;

// What the store's callbacks put backups into: each is copied at once. A call that expects one answer takes
// one add.
struct lantern_save_sink
{
    lantern::Vector<lantern::Save>* out = nullptr;
};

struct lantern_upload_sink
{
    lantern::Vector<lantern::StoredUpload>* out = nullptr;
    bool single                                 = false;
};

namespace
{

using lantern::Allocator;
using lantern::String;
using lantern::Vector;

lantern_error fresh_error() noexcept
{
    lantern_error error {};
    error.struct_size = sizeof(lantern_error);
    return error;
}

// A backup as the callbacks are given it, over a C++ one (borrowed for the call).
lantern_stored_save entry_of(const lantern::Save& save) noexcept
{
    lantern_stored_save entry {};
    entry.struct_size = sizeof(entry);
    entry.platform    = save.platform.c_str();
    entry.title_id    = save.title_id.c_str();
    entry.save_id     = save.save_id.c_str();
    entry.created     = save.created.c_str();
    entry.size        = save.size;
    copy_digest(save.sha256, entry.sha256);
    entry.slot                  = save.slot.c_str();
    entry.kind                  = save.kind.c_str();
    entry.has_game_version_code = save.game_version_code.has_value();
    entry.game_version_code     = save.game_version_code.value_or(0);
    entry.profile               = save.profile.c_str();
    entry.note                  = save.note.c_str();
    entry.device                = save.device.c_str();
    if (save.encryption)
    {
        entry.encryption_scheme = save.encryption->scheme.c_str();
        entry.encryption_key_id = save.encryption->key_id.c_str();
    }
    return entry;
}

// What a backup of the app's is, as a C++ one.
lantern::Save save_of(const lantern_stored_save& given, const Allocator& allocator)
{
    lantern::Save out { allocator };
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.save_id.assign(text(given.save_id));
    out.created.assign(text(given.created));
    out.size   = given.size;
    out.sha256 = digest_of(given.sha256);
    out.slot.assign(text(given.slot));
    out.kind.assign(text(given.kind));
    if (given.has_game_version_code)
        out.game_version_code = given.game_version_code;
    out.profile.assign(text(given.profile));
    out.note.assign(text(given.note));
    out.device.assign(text(given.device));
    if (!text(given.encryption_scheme).empty())
    {
        lantern::SaveEncryption encryption { allocator };
        encryption.scheme.assign(text(given.encryption_scheme));
        encryption.key_id.assign(text(given.encryption_key_id));
        out.encryption = std::move(encryption);
    }
    return out;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackSaveStore final : public lantern::SaveStore, public CallbackHolder<lantern_save_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<lantern::Save>> saves(
        std::string_view user, const Allocator& allocator) override
    {
        Vector<lantern::Save> found(allocator);
        lantern_save_sink sink { &found };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().saves(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "the backups"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::LibraryFile>> archive(
        std::string_view user, std::string_view save_id, const Allocator& /*allocator*/) override
    {
        std::optional<lantern::LibraryFile> out;
        lantern_file_sink sink { &out, resource() };
        const String given_user = terminated(user);
        const String given_id   = terminated(save_id);
        lantern_error error     = fresh_error();
        const lantern_status status
            = callbacks().archive(callbacks().user, view(given_user), view(given_id), &sink, &error);
        if (auto failed = problem(status, error, "a backup's archive"))
            return std::unexpected(*failed);
        return out;
    }

    [[nodiscard]] lantern::Result<bool> drop(std::string_view user, std::string_view save_id) override
    {
        const String given_user = terminated(user);
        const String given_id   = terminated(save_id);
        bool found              = false;
        lantern_error error     = fresh_error();
        const lantern_status status
            = callbacks().drop(callbacks().user, view(given_user), view(given_id), &found, &error);
        if (auto failed = problem(status, error, "removing a backup"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<void> open_upload(const lantern::StoredUpload& upload) override
    {
        const lantern_stored_save save = entry_of(upload.save);
        lantern_stored_upload given {};
        given.struct_size           = sizeof(given);
        given.id                    = upload.id.c_str();
        given.user                  = upload.user.c_str();
        given.save                  = &save;
        given.expires               = upload.expires;
        given.offset                = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().open_upload(callbacks().user, &given, &error);
        if (auto failed = problem(status, error, "opening an upload"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::StoredUpload>> upload(
        std::string_view id, const Allocator& allocator) override
    {
        Vector<lantern::StoredUpload> found(allocator);
        lantern_upload_sink sink { &found, true };
        const String given          = terminated(id);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().upload(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "an upload by its id"))
            return std::unexpected(*failed);
        if (found.empty())
            return std::nullopt;
        return std::move(found.front());
    }

    [[nodiscard]] lantern::Result<Vector<lantern::StoredUpload>> uploads(const Allocator& allocator) override
    {
        Vector<lantern::StoredUpload> found(allocator);
        lantern_upload_sink sink { &found, false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().uploads(callbacks().user, &sink, &error);
        if (auto failed = problem(status, error, "the uploads"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::uint64_t> append(
        std::string_view id, std::span<const std::byte> bytes) override
    {
        const String given          = terminated(id);
        std::uint64_t offset        = 0;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().append(callbacks().user, view(given),
            reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size(), &offset, &error);
        if (auto failed = problem(status, error, "adding bytes to an upload"))
            return std::unexpected(*failed);
        return offset;
    }

    [[nodiscard]] lantern::Result<void> truncate(std::string_view id, std::uint64_t size) override
    {
        const String given          = terminated(id);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().truncate(callbacks().user, view(given), size, &error);
        if (auto failed = problem(status, error, "cutting an upload back"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<lantern::UploadState> upload_state(std::string_view id) override
    {
        const String given = terminated(id);
        lantern_upload_state state {};
        state.struct_size           = sizeof(state);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().upload_state(callbacks().user, view(given), &state, &error);
        if (auto failed = problem(status, error, "the state of an upload"))
            return std::unexpected(*failed);
        if (state.head_size > sizeof(state.head))
            return std::unexpected(lantern::Error::make(lantern::Category::storage,
                "the app's save store gave more than 16 bytes of an upload's head"));
        lantern::UploadState out;
        out.sha256    = digest_of(state.sha256);
        out.head_size = state.head_size;
        std::memcpy(out.head.data(), state.head, state.head_size);
        return out;
    }

    [[nodiscard]] lantern::Result<void> keep_upload(std::string_view id, const lantern::Save& save) override
    {
        const String given             = terminated(id);
        const lantern_stored_save kept = entry_of(save);
        lantern_error error            = fresh_error();
        const lantern_status status = callbacks().keep_upload(callbacks().user, view(given), &kept, &error);
        if (auto failed = problem(status, error, "keeping an upload as a backup"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> abandon(std::string_view id) override
    {
        const String given          = terminated(id);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().abandon(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "dropping an upload"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "erasing an account's backups"))
            return std::unexpected(*failed);
        return {};
    }

  private:
    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    // What a callback that failed made of it (the request becomes a 500), or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's save store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_save_callbacks& c) noexcept
{
    return c.saves != nullptr && c.archive != nullptr && c.drop != nullptr && c.open_upload != nullptr
        && c.upload != nullptr && c.uploads != nullptr && c.append != nullptr && c.truncate != nullptr
        && c.upload_state != nullptr && c.keep_upload != nullptr && c.abandon != nullptr
        && c.forget != nullptr;
}

// A store from `impl`, a box of its own
template <class Impl> lantern_save_store* give_store(Resource* resource, Impl* impl)
{
    return box_new<lantern_save_store>(resource,
        lantern_save_store { impl, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); } });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_save_sink_add(lantern_save_sink* sink, const lantern_stored_save* save)
{
    if (sink == nullptr || save == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_stored_save given = copy_struct(save);
    if (text(given.platform).empty() || text(given.title_id).empty() || text(given.save_id).empty()
        || text(given.created).empty())
        return LANTERN_ERROR_USAGE;
    sink->out->push_back(save_of(given, sink->out->get_allocator()));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_upload_sink_add(
    lantern_upload_sink* sink, const lantern_stored_upload* upload)
{
    if (sink == nullptr || upload == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_stored_upload given = copy_struct(upload);
    if (text(given.id).empty() || text(given.user).empty() || given.save == nullptr)
        return LANTERN_ERROR_USAGE;
    const lantern_stored_save fields = copy_struct(given.save);
    if (text(fields.platform).empty() || text(fields.title_id).empty())
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    lantern::StoredUpload out { allocator };
    out.id.assign(text(given.id));
    out.user.assign(text(given.user));
    out.save    = save_of(fields, allocator);
    out.expires = given.expires;
    out.offset  = given.offset;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_save_store_create(const lantern_save_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_save_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackSaveStore>(resource.get(), resource.get(), copy);
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API lantern_status lantern_save_store_create_memory(
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemorySaveStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API void lantern_save_store_free(lantern_save_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}

// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
