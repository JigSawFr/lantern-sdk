// What the durable documents share (persist.hpp, durable_stores.hpp): their limits, hex, and the keys a
// version does not know, kept as they were read so that a file rewritten by an older version loses nothing.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include <lantern/json.hpp>
#include <lantern/memory.hpp>
#include <lantern/persist.hpp>

namespace lantern::detail
{

// The largest blob a durable store reads.
inline constexpr std::size_t blob_limit = std::size_t { 64 } * 1024 * 1024;

// Writes a blob, refusing one that `load` could not read back (a blob above `blob_limit`).
[[nodiscard]] inline Result<void> write_blob(BlobStore& blobs, std::string_view name, std::string_view text)
{
    if (text.size() > blob_limit)
        return fail(Category::limit, "the durable state is larger than what is read back");
    return blobs.write(name, text);
}

// The JSON limits for our own files: a string may be as long as the biggest sync value.
[[nodiscard]] json::Limits file_limits() noexcept;

void hex_encode(std::span<const std::uint8_t> bytes, String& out);
// False unless `text` is exactly `out.size()` bytes in lower or upper case hex.
[[nodiscard]] bool hex_decode(std::string_view text, std::span<std::uint8_t> out) noexcept;

// What a root object says of its `schema`.
enum class SchemaCheck : std::uint8_t
{
    current,
    newer, // a later version wrote it: treat it as absent, never write over it
    bad, // not an object, or no integer `schema`
};
[[nodiscard]] SchemaCheck check_schema(const json::Value& root) noexcept;

// The members of objects this version does not know, by the path of the object (a store's own
// scheme: "" the root, "request:r_1", ...), each as its key and its value in JSON.
struct Extras
{
    using allocator_type = Allocator;

    Vector<std::pair<String, String>> members;

    explicit Extras(const allocator_type& allocator = {})
        : members(allocator)
    {
    }
    Extras(const Extras& other, const allocator_type& allocator)
        : members(other.members, allocator)
    {
    }
    Extras(Extras&& other, const allocator_type& allocator)
        : members(std::move(other.members), allocator)
    {
    }
    Extras(const Extras&)            = default;
    Extras(Extras&&)                 = default;
    Extras& operator=(const Extras&) = default;
    Extras& operator=(Extras&&)      = default;
    ~Extras()                        = default;
};

class ExtrasMap
{
  public:
    explicit ExtrasMap(const Allocator& allocator = {})
        : allocator_(allocator)
        , kept_(allocator)
    {
    }

    // Keeps the members of `object` that are not among `known`, under `path`; forgets the path's earlier
    // ones.
    void keep(std::string_view path, const json::Value& object, std::span<const std::string_view> known);
    // Writes the members kept under `path`, inside an object the caller has opened.
    void write(json::Writer& w, std::string_view path) const;
    // Forgets a path, and every path under it.
    void forget(std::string_view path);
    void clear() { kept_.clear(); }

  private:
    Allocator allocator_;
    std::pmr::map<String, Extras, std::less<>> kept_;
};

// A blob's text parsed as a document; Category::storage when it is not JSON.
[[nodiscard]] Result<json::Document> parse_blob(std::string_view text, std::string_view what);

} // namespace lantern::detail
