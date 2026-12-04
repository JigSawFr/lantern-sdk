// The stores a server keeps across a restart (§ 5, § 11, § 20): the accounts, devices and invitations, the
// requests for games, and the sync data, in the blobs of a BlobStore (persist.hpp). Each is the memory store
// of the same name with a snapshot written after every change, so that what they answer is exactly what the
// memory store answers; a restart reads the snapshot back.
//
// What is kept, and what is not:
// - accounts: the accounts, the devices (with the SHA-256 of their token, never the token) and the
//   invitations (their code is a secret until redeemed: the blob is the app's to protect, a folder of mode
//   0600 for the POSIX one). Not the pairings, which live ten minutes at most and carry the token they
//   are about to hand over: a pairing a restart cuts is started again by the device.
// - requests: every request.
// - sync: per account, the generation, the collections with their revision, floor and items, deletions
//   included; the blob `<name>.<account>`.
// Not the nonces of signed requests: after a restart a request signed before it may be replayed within
// the signature's window (`auth.skew`); a server that cares keeps its clock and restarts rarely.
//
// A change is saved before the call that made it returns. A save that fails (Category::storage) fails the
// call, 500 for the request, and the change stays in memory; the next save writes everything again. A
// blob written by a later version of the format counts as absent and is never written over: `state()`
// says so, and every change then fails with Category::storage.
//
// The stores are not thread-safe beyond what the memory stores are: one mutex, held while the snapshot is
// written. They suit a household's server (hundreds of devices, thousands of items), not a database's load.
#pragma once

#include <cstddef>
#include <memory>
#include <mutex>
#include <set>
#include <string_view>

#include <lantern/accounts.hpp>
#include <lantern/persist.hpp>
#include <lantern/requests.hpp>
#include <lantern/sync_store.hpp>

namespace lantern
{

namespace detail
{
class ExtrasMap;
}

class DurableAccountStore final : public MemoryAccountStore
{
  public:
    // Reads the blob `name` (none: a store with no account). Category::storage when the blob is not one of
    // ours, or cannot be read.
    [[nodiscard]] static Result<std::unique_ptr<DurableAccountStore>> open(BlobStore& blobs,
        std::string_view name = "accounts", const Allocator& allocator = {}, std::size_t max_pairings = 1000);

    ~DurableAccountStore() override;
    DurableAccountStore(const DurableAccountStore&)            = delete;
    DurableAccountStore& operator=(const DurableAccountStore&) = delete;
    DurableAccountStore(DurableAccountStore&&)                 = delete;
    DurableAccountStore& operator=(DurableAccountStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableAccountStore(
        BlobStore& blobs, std::string_view name, const Allocator& allocator, std::size_t max_pairings);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableRequestStore final : public MemoryRequestStore
{
  public:
    [[nodiscard]] static Result<std::unique_ptr<DurableRequestStore>> open(
        BlobStore& blobs, std::string_view name = "requests", const Allocator& allocator = {});

    ~DurableRequestStore() override;
    DurableRequestStore(const DurableRequestStore&)            = delete;
    DurableRequestStore& operator=(const DurableRequestStore&) = delete;
    DurableRequestStore(DurableRequestStore&&)                 = delete;
    DurableRequestStore& operator=(DurableRequestStore&&)      = delete;

    [[nodiscard]] DurableState state() const noexcept { return state_; }

  private:
    DurableRequestStore(BlobStore& blobs, std::string_view name, const Allocator& allocator);
    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> changed() override;

    BlobStore* blobs_;
    String name_;
    DurableState state_ = DurableState::nothing;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

class DurableSyncStore final : public MemorySyncStore
{
  public:
    // `name` is the prefix of the blobs, `<name>.<account>`. An account's data is read the first time it is
    // asked for. The generations are drawn from `random`, which must outlive the store.
    [[nodiscard]] static Result<std::unique_ptr<DurableSyncStore>> open(BlobStore& blobs,
        RandomSource& random, std::string_view name = "sync", std::uint32_t item_limit = 10000,
        std::int64_t retention = sync_tombstone_days * 86400, const Allocator& allocator = {});

    ~DurableSyncStore() override;
    DurableSyncStore(const DurableSyncStore&)            = delete;
    DurableSyncStore& operator=(const DurableSyncStore&) = delete;
    DurableSyncStore(DurableSyncStore&&)                 = delete;
    DurableSyncStore& operator=(DurableSyncStore&&)      = delete;

    // Whether the account's data was written by a later version (state() of the blob last read). Changes
    // to such an account fail with Category::storage; the others go on.
    [[nodiscard]] bool newer(std::string_view user) const;

  private:
    DurableSyncStore(BlobStore& blobs, RandomSource& random, std::string_view name, std::uint32_t item_limit,
        std::int64_t retention, const Allocator& allocator);
    [[nodiscard]] Result<bool> recall(std::string_view user, Account& into) override;
    [[nodiscard]] Result<void> changed(std::string_view user, const Account* mine) override;
    [[nodiscard]] String blob_of(std::string_view user) const;

    BlobStore* blobs_;
    String name_;
    mutable std::mutex state_mutex_;
    std::pmr::set<String, std::less<>> newer_;
    std::unique_ptr<detail::ExtrasMap> extras_;
};

} // namespace lantern
