// The server's accounts: the C++ AccountStore (cpp/include/lantern/accounts.hpp) over the app's callbacks, or
// the library's own in memory, and the app's side of a pairing's approval.
#include "callbacks.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <lantern/accounts.hpp>
#include <lantern/server.hpp>

using namespace lantern_c;

// What the store's callbacks put into: each copies at once. A call that expects one answer takes one add.
struct lantern_account_sink
{
    lantern::Vector<lantern::StoredAccount>* out = nullptr;
    bool single                                  = false;
};

struct lantern_device_sink
{
    lantern::Vector<lantern::PairedDevice>* out = nullptr;
    bool single                                 = false;
};

struct lantern_pairing_sink
{
    lantern::Vector<lantern::PendingPairing>* out = nullptr;
    bool single                                   = false;
};

struct lantern_invitation_sink
{
    lantern::Vector<lantern::StoredInvitation>* out = nullptr;
    bool single                                     = false;
};

struct lantern_pairing_poll_sink
{
    lantern::PairingPoll* out = nullptr;
    bool set                  = false;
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

bool scopes_ok(const char* const* scopes, std::size_t count) noexcept
{
    if (count > 0 && scopes == nullptr)
        return false;
    for (std::size_t i = 0; i < count; ++i)
        if (scopes[i] == nullptr)
            return false;
    return true;
}

Vector<String> scopes_of(const char* const* scopes, std::size_t count, const Allocator& allocator)
{
    Vector<String> out(allocator);
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i)
        out.emplace_back(std::string_view(scopes[i]));
    return out;
}

std::optional<lantern::RatingCap> cap_of(const lantern_rating_cap_input* given, const Allocator& allocator)
{
    if (given == nullptr)
        return std::nullopt;
    const lantern_rating_cap_input copy = copy_struct(given);
    lantern::RatingCap cap(allocator);
    if (copy.has_age)
        cap.age = copy.age;
    cap.system.assign(text(copy.system));
    cap.rating.assign(text(copy.rating));
    cap.unrated.assign(text(copy.unrated));
    return cap;
}

lantern_rating_cap_input cap_to_c(const lantern::RatingCap& cap) noexcept
{
    lantern_rating_cap_input out {};
    out.struct_size = sizeof(out);
    out.has_age     = cap.age.has_value();
    out.age         = cap.age.value_or(0);
    out.system      = cap.system.c_str();
    out.rating      = cap.rating.c_str();
    out.unrated     = cap.unrated.c_str();
    return out;
}

// The members of a list of strings as the pointers a callback is given.
Vector<const char*> pointers_of(const Vector<String>& values, Resource* resource)
{
    Vector<const char*> out { Allocator(resource) };
    out.reserve(values.size());
    for (const String& value : values)
        out.push_back(value.c_str());
    return out;
}

// What the callbacks of the store are given, as C structs over the C++ ones (borrowed for the call).
struct DeviceView
{
    Vector<const char*> scopes;
    lantern_rating_cap_input cap {};
    lantern_device_info info {};

    DeviceView(const lantern::PairedDevice& device, Resource* resource)
        : scopes(pointers_of(device.scopes, resource))
    {
        info.struct_size = sizeof(info);
        info.id          = device.id.c_str();
        info.user        = device.user.c_str();
        info.name        = device.name.c_str();
        info.scopes      = scopes.data();
        info.scope_count = scopes.size();
        if (device.key)
        {
            info.has_key = true;
            std::memcpy(info.key, device.key->data(), sizeof(info.key));
        }
        info.created = device.created;
        if (device.expires)
        {
            info.has_expires = true;
            info.expires     = *device.expires;
        }
        if (device.rating_cap)
        {
            cap             = cap_to_c(*device.rating_cap);
            info.rating_cap = &cap;
        }
        info.invitation = device.invitation.c_str();
    }
    DeviceView(const DeviceView&)            = delete;
    DeviceView& operator=(const DeviceView&) = delete;
    DeviceView(DeviceView&&)                 = delete;
    DeviceView& operator=(DeviceView&&)      = delete;
    ~DeviceView()                            = default;
};

struct PairingView
{
    Vector<const char*> scopes;
    Vector<const char*> granted;
    lantern_pairing_info info {};

    PairingView(const lantern::PendingPairing& pairing, Resource* resource)
        : scopes(pointers_of(pairing.scopes, resource))
        , granted(pointers_of(pairing.granted, resource))
    {
        info.struct_size = sizeof(info);
        info.poll        = pairing.poll.c_str();
        info.id          = pairing.id.c_str();
        info.code        = pairing.code.c_str();
        info.device      = pairing.device.c_str();
        info.scopes      = scopes.data();
        info.scope_count = scopes.size();
        if (pairing.key)
        {
            info.has_key = true;
            std::memcpy(info.key, pairing.key->data(), sizeof(info.key));
        }
        info.created  = pairing.created;
        info.expires  = pairing.expires;
        info.interval = pairing.interval;
        switch (pairing.state)
        {
            case lantern::PendingPairing::State::waiting:
                info.state = LANTERN_PAIRING_WAITING;
                break;
            case lantern::PendingPairing::State::approved:
                info.state = LANTERN_PAIRING_APPROVED;
                break;
            case lantern::PendingPairing::State::refused:
                info.state = LANTERN_PAIRING_REFUSED;
                break;
        }
        info.user          = pairing.user.c_str();
        info.granted       = granted.data();
        info.granted_count = granted.size();
        info.token         = pairing.token.c_str();
        if (pairing.token_lifetime)
        {
            info.has_token_lifetime = true;
            info.token_lifetime     = *pairing.token_lifetime;
        }
        if (pairing.polled)
        {
            info.has_polled = true;
            info.polled     = *pairing.polled;
        }
    }
    PairingView(const PairingView&)            = delete;
    PairingView& operator=(const PairingView&) = delete;
    PairingView(PairingView&&)                 = delete;
    PairingView& operator=(PairingView&&)      = delete;
    ~PairingView()                             = default;
};

// The app's callbacks, as the C++ library's store.
// NOLINTNEXTLINE(misc-multiple-inheritance): the interface is the library's, the holder the callbacks' own
class CallbackAccountStore final : public lantern::AccountStore,
                                   public CallbackHolder<lantern_account_callbacks>
{
  public:
    using CallbackHolder::CallbackHolder;

    [[nodiscard]] bool administers() const noexcept override { return callbacks().accounts != nullptr; }

    [[nodiscard]] lantern::Result<std::optional<lantern::StoredAccount>> account(
        std::string_view name, const Allocator& allocator) override
    {
        Vector<lantern::StoredAccount> found(allocator);
        lantern_account_sink sink { &found, true };
        const String given          = terminated(name);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().account(callbacks().user, view(given), &sink, &error);
        if (auto failed = problem(status, error, "the account"))
            return std::unexpected(*failed);
        if (found.empty())
            return std::optional<lantern::StoredAccount> {};
        return std::optional<lantern::StoredAccount>(std::move(found.front()));
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::PairedDevice>> device_of(
        const lantern::Digest& token_hash, std::int64_t now, const Allocator& allocator) override
    {
        Vector<lantern::PairedDevice> found(allocator);
        lantern_device_sink sink { &found, true };
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().device_of(callbacks().user, token_hash.data(), now, &sink, &error);
        if (auto failed = problem(status, error, "the device of a token"))
            return std::unexpected(*failed);
        if (found.empty())
            return std::optional<lantern::PairedDevice> {};
        return std::optional<lantern::PairedDevice>(std::move(found.front()));
    }

    [[nodiscard]] lantern::Result<void> add_device(
        const lantern::PairedDevice& device, const lantern::Digest& token_hash) override
    {
        const DeviceView given(device, resource());
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().add_device(callbacks().user, &given.info, token_hash.data(), &error);
        if (auto failed = problem(status, error, "keeping a device"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<Vector<lantern::PairedDevice>> devices(
        std::string_view user, std::int64_t now, const Allocator& allocator) override
    {
        return listed_devices(callbacks().devices, user, now, allocator, "the devices of an account");
    }

    [[nodiscard]] lantern::Result<bool> revoke_device(std::string_view id) override
    {
        return flag(callbacks().revoke_device, id, "revoking a device");
    }

    [[nodiscard]] lantern::Result<lantern::PairingAdded> add_pairing(
        const lantern::PendingPairing& entry, std::int64_t now) override
    {
        const PairingView given(entry, resource());
        lantern_pairing_added result = LANTERN_PAIRING_ADDED;
        lantern_error error          = fresh_error();
        const lantern_status status
            = callbacks().add_pairing(callbacks().user, &given.info, now, &result, &error);
        if (auto failed = problem(status, error, "keeping a pairing"))
            return std::unexpected(*failed);
        switch (result)
        {
            case LANTERN_PAIRING_ADDED:
                return lantern::PairingAdded::added;
            case LANTERN_PAIRING_FULL:
                return lantern::PairingAdded::full;
            case LANTERN_PAIRING_CODE_TAKEN:
                return lantern::PairingAdded::code_taken;
            default:
                return lantern::fail(
                    lantern::Category::storage, "the app's store gave an unknown answer to add_pairing");
        }
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::PendingPairing>> pairing(
        std::string_view poll, std::int64_t now, const Allocator& allocator) override
    {
        return one_pairing(callbacks().pairing, poll, now, allocator, "a pairing");
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::PendingPairing>> pairing_by_code(
        std::string_view code, std::int64_t now, const Allocator& allocator) override
    {
        return one_pairing(callbacks().pairing_by_code, code, now, allocator, "a pairing by its code");
    }

    [[nodiscard]] lantern::Result<bool> approve_pairing(std::string_view poll, std::string_view user,
        std::span<const std::string_view> granted, std::string_view token,
        std::optional<std::int64_t> token_lifetime, std::int64_t now) override
    {
        const String given_poll  = terminated(poll);
        const String given_user  = terminated(user);
        const String given_token = terminated(token);
        Vector<String> held { Allocator(resource()) };
        Vector<const char*> scopes { Allocator(resource()) };
        held.reserve(granted.size());
        for (const std::string_view scope : granted)
            held.emplace_back(scope);
        for (const String& scope : held)
            scopes.push_back(scope.c_str());
        bool done                   = false;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().approve_pairing(callbacks().user, view(given_poll),
            view(given_user), scopes.data(), scopes.size(), view(given_token), token_lifetime.has_value(),
            token_lifetime.value_or(0), now, &done, &error);
        if (auto failed = problem(status, error, "approving a pairing"))
            return std::unexpected(*failed);
        return done;
    }

    [[nodiscard]] lantern::Result<bool> refuse_pairing(std::string_view poll, std::int64_t now) override
    {
        const String given  = terminated(poll);
        bool done           = false;
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().refuse_pairing(callbacks().user, view(given), now, &done, &error);
        if (auto failed = problem(status, error, "refusing a pairing"))
            return std::unexpected(*failed);
        return done;
    }

    [[nodiscard]] lantern::Result<lantern::PairingPoll> poll_pairing(
        std::string_view poll, std::int64_t now, const Allocator& allocator) override
    {
        lantern::PairingPoll found(allocator);
        lantern_pairing_poll_sink sink { &found, false };
        const String given  = terminated(poll);
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().poll_pairing(callbacks().user, view(given), now, &sink, &error);
        if (auto failed = problem(status, error, "polling a pairing"))
            return std::unexpected(*failed);
        // A store that said nothing found nothing: the pairing is gone
        if (!sink.set)
            found.kind = lantern::PairingPoll::Kind::unknown;
        return found;
    }

    [[nodiscard]] lantern::Result<void> forget_user(std::string_view user) override
    {
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().forget_user(callbacks().user, view(given), &error);
        if (auto failed = problem(status, error, "forgetting an account's pairings"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<Vector<lantern::StoredAccount>> accounts(
        const Allocator& allocator) override
    {
        Vector<lantern::StoredAccount> found(allocator);
        lantern_account_sink sink { &found, false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().accounts(callbacks().user, &sink, &error);
        if (auto failed = problem(status, error, "the accounts"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<bool> create_account(const lantern::StoredAccount& account) override
    {
        const Vector<const char*> scopes = pointers_of(account.scopes, resource());
        lantern_account_info given {};
        given.struct_size           = sizeof(given);
        given.name                  = account.name.c_str();
        given.scopes                = scopes.data();
        given.scope_count           = scopes.size();
        given.frozen                = account.frozen;
        given.created               = account.created;
        bool created                = false;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().create_account(callbacks().user, &given, &created, &error);
        if (auto failed = problem(status, error, "keeping an account"))
            return std::unexpected(*failed);
        return created;
    }

    [[nodiscard]] lantern::Result<bool> change_account(
        std::string_view name, std::optional<bool> frozen, const Vector<String>* scopes) override
    {
        const String given                = terminated(name);
        const Vector<const char*> pointed = scopes != nullptr ? pointers_of(*scopes, resource())
                                                              : Vector<const char*> { Allocator(resource()) };
        bool found                        = false;
        lantern_error error               = fresh_error();
        const lantern_status status       = callbacks().change_account(callbacks().user, view(given),
                  frozen.has_value(), frozen.value_or(false), scopes != nullptr ? pointed.data() : nullptr,
                  pointed.size(), &found, &error);
        if (auto failed = problem(status, error, "changing an account"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<bool> delete_account(std::string_view name) override
    {
        return flag(callbacks().delete_account, name, "deleting an account");
    }

    [[nodiscard]] lantern::Result<Vector<lantern::PairedDevice>> all_devices(
        std::string_view user, std::int64_t now, const Allocator& allocator) override
    {
        return listed_devices(callbacks().all_devices, user, now, allocator, "the devices");
    }

    [[nodiscard]] lantern::Result<Vector<lantern::PendingPairing>> waiting_pairings(
        std::int64_t now, const Allocator& allocator) override
    {
        Vector<lantern::PendingPairing> found(allocator);
        lantern_pairing_sink sink { &found, false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().waiting_pairings(callbacks().user, now, &sink, &error);
        if (auto failed = problem(status, error, "the waiting pairings"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::PendingPairing>> pairing_by_id(
        std::string_view id, std::int64_t now, const Allocator& allocator) override
    {
        return one_pairing(callbacks().pairing_by_id, id, now, allocator, "a pairing by its id");
    }

    [[nodiscard]] lantern::Result<void> add_invitation(const lantern::StoredInvitation& invitation) override
    {
        const Vector<const char*> scopes = pointers_of(invitation.scopes, resource());
        lantern_rating_cap_input cap {};
        lantern_invitation_info given {};
        given.struct_size = sizeof(given);
        given.id          = invitation.id.c_str();
        given.code        = invitation.code.c_str();
        given.user        = invitation.user.c_str();
        given.scopes      = scopes.data();
        given.scope_count = scopes.size();
        given.expires     = invitation.expires;
        given.devices     = invitation.devices;
        given.used        = invitation.used;
        if (invitation.rating_cap)
        {
            cap              = cap_to_c(*invitation.rating_cap);
            given.rating_cap = &cap;
        }
        given.note                  = invitation.note.c_str();
        given.created               = invitation.created;
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().add_invitation(callbacks().user, &given, &error);
        if (auto failed = problem(status, error, "keeping an invitation"))
            return std::unexpected(*failed);
        return {};
    }

    [[nodiscard]] lantern::Result<Vector<lantern::StoredInvitation>> invitations(
        std::int64_t now, const Allocator& allocator) override
    {
        Vector<lantern::StoredInvitation> found(allocator);
        lantern_invitation_sink sink { &found, false };
        lantern_error error         = fresh_error();
        const lantern_status status = callbacks().invitations(callbacks().user, now, &sink, &error);
        if (auto failed = problem(status, error, "the invitations"))
            return std::unexpected(*failed);
        return found;
    }

    [[nodiscard]] lantern::Result<bool> revoke_invitation(std::string_view id) override
    {
        return flag(callbacks().revoke_invitation, id, "revoking an invitation");
    }

    [[nodiscard]] lantern::Result<std::optional<lantern::StoredInvitation>> redeem_invitation(
        std::string_view code, std::int64_t now, const Allocator& allocator) override
    {
        Vector<lantern::StoredInvitation> found(allocator);
        lantern_invitation_sink sink { &found, true };
        const String given  = terminated(code);
        lantern_error error = fresh_error();
        const lantern_status status
            = callbacks().redeem_invitation(callbacks().user, view(given), now, &sink, &error);
        if (auto failed = problem(status, error, "redeeming an invitation"))
            return std::unexpected(*failed);
        if (found.empty())
            return std::optional<lantern::StoredInvitation> {};
        return std::optional<lantern::StoredInvitation>(std::move(found.front()));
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
        std::string detail = "the app's account store failed: ";
        detail += what;
        return from_callback(status, &error, lantern::Category::storage, detail);
    }

    template <class Call>
    lantern::Result<Vector<lantern::PairedDevice>> listed_devices(
        Call call, std::string_view user, std::int64_t now, const Allocator& allocator, const char* what)
    {
        Vector<lantern::PairedDevice> found(allocator);
        lantern_device_sink sink { &found, false };
        const String given          = terminated(user);
        lantern_error error         = fresh_error();
        const lantern_status status = call(callbacks().user, view(given), now, &sink, &error);
        if (auto failed = problem(status, error, what))
            return std::unexpected(*failed);
        return found;
    }

    template <class Call>
    lantern::Result<std::optional<lantern::PendingPairing>> one_pairing(
        Call call, std::string_view key, std::int64_t now, const Allocator& allocator, const char* what)
    {
        Vector<lantern::PendingPairing> found(allocator);
        lantern_pairing_sink sink { &found, true };
        const String given          = terminated(key);
        lantern_error error         = fresh_error();
        const lantern_status status = call(callbacks().user, view(given), now, &sink, &error);
        if (auto failed = problem(status, error, what))
            return std::unexpected(*failed);
        if (found.empty())
            return std::optional<lantern::PendingPairing> {};
        return std::optional<lantern::PendingPairing>(std::move(found.front()));
    }

    template <class Call> lantern::Result<bool> flag(Call call, std::string_view key, const char* what)
    {
        const String given          = terminated(key);
        bool found                  = false;
        lantern_error error         = fresh_error();
        const lantern_status status = call(callbacks().user, view(given), &found, &error);
        if (auto failed = problem(status, error, what))
            return std::unexpected(*failed);
        return found;
    }
};

bool complete(const lantern_account_callbacks& c) noexcept
{
    const bool core = c.account != nullptr && c.device_of != nullptr && c.add_device != nullptr
        && c.devices != nullptr && c.revoke_device != nullptr && c.add_pairing != nullptr
        && c.pairing != nullptr && c.pairing_by_code != nullptr && c.approve_pairing != nullptr
        && c.refuse_pairing != nullptr && c.poll_pairing != nullptr && c.forget_user != nullptr;
    const std::array<bool, 11> admin { c.accounts != nullptr, c.create_account != nullptr,
        c.change_account != nullptr, c.delete_account != nullptr, c.all_devices != nullptr,
        c.waiting_pairings != nullptr, c.pairing_by_id != nullptr, c.add_invitation != nullptr,
        c.invitations != nullptr, c.revoke_invitation != nullptr, c.redeem_invitation != nullptr };
    const auto given = static_cast<std::size_t>(std::ranges::count(admin, true));
    return core && (given == 0 || given == admin.size());
}

// A store from `impl`, a box of its own
template <class Impl>
lantern_account_store* give_store(Resource* resource, Impl* impl, lantern::MemoryAccountStore* memory)
{
    return box_new<lantern_account_store>(resource,
        lantern_account_store {
            impl, memory, impl, [](void* object) noexcept { unbox(static_cast<Impl*>(object)); } });
}

} // namespace

// NOLINTBEGIN(readability-identifier-naming,misc-use-internal-linkage)
LANTERN_API lantern_status lantern_account_sink_add(
    lantern_account_sink* sink, const lantern_account_info* account)
{
    if (sink == nullptr || account == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_account_info given = copy_struct(account);
    if (given.name == nullptr || !scopes_ok(given.scopes, given.scope_count))
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    lantern::StoredAccount out(allocator);
    out.name.assign(given.name);
    out.scopes  = scopes_of(given.scopes, given.scope_count, allocator);
    out.frozen  = given.frozen;
    out.created = given.created;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_device_sink_add(
    lantern_device_sink* sink, const lantern_device_info* device)
{
    if (sink == nullptr || device == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_device_info given = copy_struct(device);
    if (given.id == nullptr || given.user == nullptr || !scopes_ok(given.scopes, given.scope_count))
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    lantern::PairedDevice out(allocator);
    out.id.assign(given.id);
    out.user.assign(given.user);
    out.name.assign(text(given.name));
    out.scopes = scopes_of(given.scopes, given.scope_count, allocator);
    if (given.has_key)
    {
        lantern::PublicKey key {};
        std::memcpy(key.data(), given.key, key.size());
        out.key = key;
    }
    out.created = given.created;
    if (given.has_expires)
        out.expires = given.expires;
    out.rating_cap = cap_of(given.rating_cap, allocator);
    out.invitation.assign(text(given.invitation));
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_pairing_sink_add(
    lantern_pairing_sink* sink, const lantern_pairing_info* pairing)
{
    if (sink == nullptr || pairing == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_pairing_info given = copy_struct(pairing);
    if (given.poll == nullptr || given.code == nullptr || !scopes_ok(given.scopes, given.scope_count)
        || !scopes_ok(given.granted, given.granted_count))
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    lantern::PendingPairing out(allocator);
    out.poll.assign(given.poll);
    out.id.assign(text(given.id));
    out.code.assign(given.code);
    out.device.assign(text(given.device));
    out.scopes = scopes_of(given.scopes, given.scope_count, allocator);
    if (given.has_key)
    {
        lantern::PublicKey key {};
        std::memcpy(key.data(), given.key, key.size());
        out.key = key;
    }
    out.created  = given.created;
    out.expires  = given.expires;
    out.interval = given.interval;
    switch (given.state)
    {
        case LANTERN_PAIRING_WAITING:
            out.state = lantern::PendingPairing::State::waiting;
            break;
        case LANTERN_PAIRING_APPROVED:
            out.state = lantern::PendingPairing::State::approved;
            break;
        case LANTERN_PAIRING_REFUSED:
            out.state = lantern::PendingPairing::State::refused;
            break;
        default:
            return LANTERN_ERROR_USAGE;
    }
    out.user.assign(text(given.user));
    out.granted = scopes_of(given.granted, given.granted_count, allocator);
    out.token.assign(text(given.token));
    if (given.has_token_lifetime)
        out.token_lifetime = given.token_lifetime;
    if (given.has_polled)
        out.polled = given.polled;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_invitation_sink_add(
    lantern_invitation_sink* sink, const lantern_invitation_info* invitation)
{
    if (sink == nullptr || invitation == nullptr || (sink->single && !sink->out->empty()))
        return LANTERN_ERROR_USAGE;
    const lantern_invitation_info given = copy_struct(invitation);
    if (given.id == nullptr || given.code == nullptr || given.user == nullptr
        || !scopes_ok(given.scopes, given.scope_count))
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->get_allocator();
    lantern::StoredInvitation out(allocator);
    out.id.assign(given.id);
    out.code.assign(given.code);
    out.user.assign(given.user);
    out.scopes     = scopes_of(given.scopes, given.scope_count, allocator);
    out.expires    = given.expires;
    out.devices    = given.devices;
    out.used       = given.used;
    out.rating_cap = cap_of(given.rating_cap, allocator);
    out.note.assign(text(given.note));
    out.created = given.created;
    sink->out->push_back(std::move(out));
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_pairing_poll_sink_set(
    lantern_pairing_poll_sink* sink, const lantern_pairing_poll_info* poll)
{
    if (sink == nullptr || poll == nullptr || sink->set)
        return LANTERN_ERROR_USAGE;
    const lantern_pairing_poll_info given = copy_struct(poll);
    if (!scopes_ok(given.scopes, given.scope_count))
        return LANTERN_ERROR_USAGE;
    const Allocator allocator = sink->out->token.get_allocator();
    switch (given.kind)
    {
        case LANTERN_PAIRING_POLL_UNKNOWN:
            sink->out->kind = lantern::PairingPoll::Kind::unknown;
            break;
        case LANTERN_PAIRING_POLL_REFUSED:
            sink->out->kind = lantern::PairingPoll::Kind::refused;
            break;
        case LANTERN_PAIRING_POLL_TOO_SOON:
            sink->out->kind = lantern::PairingPoll::Kind::too_soon;
            break;
        case LANTERN_PAIRING_POLL_PENDING:
            sink->out->kind = lantern::PairingPoll::Kind::waiting;
            break;
        case LANTERN_PAIRING_POLL_APPROVED:
            sink->out->kind = lantern::PairingPoll::Kind::approved;
            break;
        default:
            return LANTERN_ERROR_USAGE;
    }
    sink->out->retry_after = given.retry_after;
    sink->out->token.assign(text(given.token));
    sink->out->scopes = scopes_of(given.scopes, given.scope_count, allocator);
    sink->out->bound  = given.bound;
    if (given.has_token_lifetime)
        sink->out->token_lifetime = given.token_lifetime;
    sink->set = true;
    return LANTERN_OK;
}

LANTERN_API lantern_status lantern_account_store_create(const lantern_account_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    if (callbacks == nullptr)
        return usage(error, "callbacks is NULL");
    const lantern_account_callbacks copy = copy_struct(callbacks);
    if (!complete(copy))
        return usage(error, "a callback the store needs is NULL (the administration callbacks: all or none)");
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<CallbackAccountStore>(resource.get(), resource.get(), copy);
    *out       = give_store(resource.get(), impl, nullptr);
    return ok(error);
}

LANTERN_API lantern_status lantern_account_store_create_memory(
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error)
{
    if (out == nullptr)
        return usage(error, "out is NULL");
    *out = nullptr;
    const ScopedResource resource(allocator);
    if (!resource)
        return usage(error, "an allocator without its functions");
    auto* impl = box_new<lantern::MemoryAccountStore>(resource.get(), Allocator(resource.get()));
    *out       = give_store(resource.get(), impl, impl);
    return ok(error);
}

LANTERN_API void lantern_account_store_free(lantern_account_store* store)
{
    if (store == nullptr)
        return;
    store->destroy(store->object);
    unbox(store);
}

LANTERN_API lantern_status lantern_account_store_add_account(
    lantern_account_store* store, const lantern_account_info* account, lantern_error* error)
{
    if (store == nullptr || account == nullptr)
        return usage(error, "store and account are required");
    if (store->memory == nullptr)
        return usage(
            error, "only a store made by lantern_account_store_create_memory() takes accounts this way");
    const lantern_account_info given = copy_struct(account);
    if (given.name == nullptr || !scopes_ok(given.scopes, given.scope_count))
        return usage(error, "the account has no name, or a scope is NULL");
    std::array<std::string_view, 8> scopes {};
    if (given.scope_count > scopes.size())
        return usage(error, "an account holds at most the eight scopes of § 4.2");
    for (std::size_t i = 0; i < given.scope_count; ++i)
        scopes[i] = given.scopes[i];
    auto added = store->memory->add_account(given.name,
        std::span<const std::string_view>(scopes.data(), given.scope_count), given.frozen, given.created);
    if (!added)
        return fail(error, added.error());
    return ok(error);
}

LANTERN_API lantern_status lantern_account_store_add_token(lantern_account_store* store, lantern_str token,
    lantern_str account, lantern_str device_name, const char* const* scopes, size_t scope_count,
    const uint8_t* key, int64_t created, const int64_t* expires, lantern_error* error)
{
    if (store == nullptr)
        return usage(error, "store is NULL");
    if (store->memory == nullptr)
        return usage(
            error, "only a store made by lantern_account_store_create_memory() takes tokens this way");
    if (!scopes_ok(scopes, scope_count) || scope_count > 8 || (token.size > 0 && token.data == nullptr)
        || (account.size > 0 && account.data == nullptr)
        || (device_name.size > 0 && device_name.data == nullptr))
        return usage(error, "a string is NULL, or there are more than eight scopes");
    std::array<std::string_view, 8> named {};
    for (std::size_t i = 0; i < scope_count; ++i)
        named[i] = scopes[i];
    std::optional<lantern::PublicKey> bound;
    if (key != nullptr)
    {
        lantern::PublicKey copy {};
        std::memcpy(copy.data(), key, copy.size());
        bound = copy;
    }
    const auto as_view = [](lantern_str value) {
        return value.data == nullptr ? std::string_view() : std::string_view(value.data, value.size);
    };
    auto added = store->memory->add_token(as_view(token), as_view(account), as_view(device_name),
        std::span<const std::string_view>(named.data(), scope_count), bound, created,
        expires != nullptr ? std::optional<std::int64_t>(*expires) : std::nullopt);
    if (!added)
        return fail(error, added.error());
    return ok(error);
}

// NOLINTEND(readability-identifier-naming,misc-use-internal-linkage)
