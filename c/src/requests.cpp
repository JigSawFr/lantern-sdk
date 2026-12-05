// The server's requests for games (§ 11): the C++ RequestStore (cpp/include/lantern/requests.hpp) over the
// app's callbacks, or the library's own in memory.
#include "callbacks.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <lantern/requests.hpp>

using namespace lantern_c;

// What the store's callbacks put into: each request is copied at once. A call that expects one answer takes
// one add.
struct lantern_request_sink
{
    lantern::Vector<lantern::StoredRequest>* out = nullptr;
    bool single                                  = false;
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

// What the callbacks of the store are given, as a C struct over the C++ one (borrowed for the call).
lantern_request_info info_of(const lantern::StoredRequest& request) noexcept
{
    lantern_request_info info {};
    info.struct_size = sizeof(info);
    info.id          = request.id.c_str();
    info.user        = request.user.c_str();
    info.platform    = request.platform.c_str();
    info.title_id    = request.title_id.c_str();
    info.name        = request.name.c_str();
    info.status      = request.status.c_str();
    info.created     = request.created;
    info.updated     = request.updated;
    info.reason      = request.reason.c_str();
    return info;
}

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackRequestStore final : public lantern::RequestStore,
                                   public CallbackHolder<lantern_request_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] lantern::Result<Vector<lantern::StoredRequest>> requests(
        std::string_view user, const Allocator& allocator) override
    {
        Vector<lantern::StoredRequest> found(allocator);
        lantern_request_sink sink { &found, false };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().requests(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "the requests"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::StoredRequest>> request(
        std::string_view id, const Allocator& allocator) override
    {
        Vector<lantern::StoredRequest> found(allocator);
        lantern_request_sink sink { &found, true };
        const String given          = terminated(id);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().request(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "a request by its id"))
            return std::unexpected(*failed);
        return first(found);
    }

    [[nodiscard]] lantern::Result<void> add(const lantern::StoredRequest& request) override
    {
        const lantern_request_info given = info_of(request);
        lantern_error error              = fresh_error();
        const lantern_status status      = callbacks().add(callbacks().user, &given, &error);
        if (auto failed = problem(status, error, "keeping a request"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<bool> set_status(
        std::string_view id, std::string_view status, std::string_view reason, std::int64_t updated) override
    {
        const String given_id       = terminated(id);
        const String given_status   = terminated(status);
        const String given_reason   = terminated(reason);
        bool found                  = false;
        lantern_error error         = fresh_error();
        const lantern_status result = callbacks().set_status(callbacks().user, view(given_id),
            view(given_status), view(given_reason), updated, &found, &error);
        if (auto failed = problem(result, error, "changing a request's status"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::StoredRequest>> remove(
        std::string_view user, std::string_view id, const Allocator& allocator) override
    {
        Vector<lantern::StoredRequest> found(allocator);
        lantern_request_sink sink { &found, true };
        const String given_user = terminated(user);
        const String given_id   = terminated(id);
        lantern_error error     = fresh_error();
        const lantern_status status
            = callbacks().remove(callbacks().user, view(given_user), view(given_id), &sink, &error);
        if (auto failed = problem(status, error, "removing a request"))
            return std::unexpected(*failed);
        return first(found);
    }

    [[nodiscard]] lantern::Result<void> forget(std::string_view user) override
    {
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "erasing an account's requests"))
            return std::unexpected(*failed);
        return {};
    }

  private:
    [[nodiscard]] String terminated(std::string_view value) const
    {
        return String(value, Allocator(resource()));
    }

    static std::optional<lantern::StoredRequest> first(Vector<lantern::StoredRequest>& found)
    {
        if (found.empty())
            return std::nullopt;
        return std::optional<lantern::StoredRequest>(std::move(found.front()));
    }

    // What a callback that failed made of it (the request becomes a 500), or nothing.
    static std::optional<lantern::Error> problem(
        lantern_status status, const lantern_error& error, const char* what)
    {
        if (status == LANTERN_OK)
            return std::nullopt;
        std::string detail = "the app's request store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }
};

bool complete(const lantern_request_callbacks& c) noexcept
{
    return c.requests != nullptr && c.request != nullptr && c.add != nullptr && c.set_status != nullptr
        && c.remove != nullptr && c.forget != nullptr;
}

// A store from `impl`, a box of its own
template <class Impl> lantern_request_store* give_store(Resource* resource, Impl* impl)
{
    return box_new<lantern_request_store>(resource,
        lantern_request_store {
            impl, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); } });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_request_sink_add(
    lantern_request_sink* sink, const lantern_request_info* request)
{
    if (sink == nullptr || request == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_request_info given = copy_struct(request);
    if (text(given.id).empty() || text(given.user).empty() || text(given.platform).empty()
        || text(given.title_id).empty() || text(given.status).empty())
        return LANTERN_ERROR_USAGE;
    lantern::StoredRequest out { sink->out->get_allocator() };
    out.id.assign(text(given.id));
    out.user.assign(text(given.user));
    out.platform.assign(text(given.platform));
    out.title_id.assign(text(given.title_id));
    out.name.assign(text(given.name));
    out.status.assign(text(given.status));
    out.created = given.created;
    out.updated = given.updated;
    out.reason.assign(text(given.reason));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_request_store_create(const lantern_request_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_request_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackRequestStore>(resource.get(), resource.get(), copy);
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API lantern_status lantern_request_store_create_memory(
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryRequestStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl);
    return ok(error);
}

LANTERN_API void lantern_request_store_free(lantern_request_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}

// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
