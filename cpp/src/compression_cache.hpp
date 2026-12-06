// A small cache of compressed documents (§ 2.1): a document a library serves again and again (the apps
// list, a catalog page) is compressed once, not once per request. The key is the SHA-256 of the document
// and the coding, so a changed document is a new entry and an old one is never served in its place.
#pragma once

#include <cstddef>
#include <mutex>

#include <lantern/coding.hpp>
#include <lantern/memory.hpp>
#include <lantern/sha256.hpp>

namespace lantern
{

class CompressionCache final
{
  public:
    // The most entries kept, the most bytes kept (all together), and the largest entry kept: a larger one
    // would push the others out for one request's gain.
    static constexpr std::size_t max_entries = 64;
    static constexpr std::size_t max_bytes   = 8U * 1024U * 1024U;
    static constexpr std::size_t max_entry   = 2U * 1024U * 1024U;

    explicit CompressionCache(const Allocator& memory)
        : memory_(memory)
        , entries_(memory)
    {
    }

    // Copies the kept form of the document with `digest` in `coding` into `out`; false when none is kept.
    [[nodiscard]] bool find(const Digest& digest, ContentCoding coding, String& out) const
    {
        const std::scoped_lock lock(mutex_);
        for (const auto& entry : entries_)
            if (entry.coding == coding && entry.digest == digest)
            {
                out.assign(entry.packed.data(), entry.packed.size());
                return true;
            }
        return false;
    }

    // Keeps `packed`, the oldest entries going out first. Two requests that compressed the same new
    // document at once keep one of the two.
    void store(const Digest& digest, ContentCoding coding, const String& packed)
    {
        if (packed.size() > max_entry)
            return;
        const std::scoped_lock lock(mutex_);
        for (const auto& entry : entries_)
            if (entry.coding == coding && entry.digest == digest)
                return;
        entries_.push_back(Entry { digest, coding, String(packed.data(), packed.size(), memory_) });
        bytes_ += packed.size();
        while (entries_.size() > max_entries || bytes_ > max_bytes)
        {
            bytes_ -= entries_.front().packed.size();
            entries_.erase(entries_.begin());
        }
    }

    [[nodiscard]] std::size_t size() const
    {
        const std::scoped_lock lock(mutex_);
        return entries_.size();
    }

  private:
    struct Entry
    {
        Digest digest;
        ContentCoding coding;
        String packed;
    };

    Allocator memory_;
    mutable std::mutex mutex_;
    Vector<Entry> entries_;
    std::size_t bytes_ = 0;
};

} // namespace lantern
