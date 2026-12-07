// Durable state (persist.hpp): the blobs in memory, the server's secret, the event log in a blob, and what
// the durable documents share (persist_internal.hpp).
#include <lantern/persist.hpp>

#include <algorithm>
#include <charconv>

#include <lantern/encoding.hpp>
#include <lantern/hkdf.hpp>

#include "persist_internal.hpp"

namespace lantern
{

bool is_blob_name(std::string_view name) noexcept
{
    if (name.empty() || name.size() > 96 || name.front() == '.')
        return false;
    return std::ranges::all_of(name,
        [](char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.'
                || c == '_' || c == '-';
        });
}

namespace detail
{

json::Limits file_limits() noexcept
{
    json::Limits limits;
    limits.max_document = blob_limit;
    limits.max_string   = std::size_t { 1 } * 1024 * 1024;
    limits.max_memory   = std::size_t { 256 } * 1024 * 1024;
    return limits;
}

void hex_encode(std::span<const std::uint8_t> bytes, String& out)
{
    constexpr std::string_view digits = "0123456789abcdef";
    for (const std::uint8_t byte : bytes)
    {
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 0x0FU]);
    }
}

bool hex_decode(std::string_view text, std::span<std::uint8_t> out) noexcept
{
    if (text.size() != out.size() * 2)
        return false;
    const auto nibble = [](char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < out.size(); ++i)
    {
        const int high = nibble(text[2 * i]);
        const int low  = nibble(text[2 * i + 1]);
        if (high < 0 || low < 0)
            return false;
        out[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return true;
}

SchemaCheck check_schema(const json::Value& root) noexcept
{
    if (!root.is_object())
        return SchemaCheck::bad;
    const json::Value* schema = root.find("schema");
    if (schema == nullptr || !schema->is_number())
        return SchemaCheck::bad;
    const auto number = schema->to_u64();
    if (!number || *number == 0)
        return SchemaCheck::bad;
    return *number > durable_schema ? SchemaCheck::newer : SchemaCheck::current;
}

void ExtrasMap::keep(
    std::string_view path, const json::Value& object, std::span<const std::string_view> known)
{
    const auto found = kept_.find(path);
    if (found != kept_.end())
        kept_.erase(found);
    Extras extras(allocator_);
    for (const json::Member& member : object.members())
    {
        if (std::ranges::find(known, member.key) != known.end())
            continue;
        String raw(allocator_);
        json::Writer w(raw);
        w.value(member.value);
        extras.members.emplace_back(String(member.key, allocator_), std::move(raw));
    }
    if (!extras.members.empty())
        kept_.emplace(String(path, allocator_), std::move(extras));
}

void ExtrasMap::write(json::Writer& w, std::string_view path) const
{
    const auto found = kept_.find(path);
    if (found == kept_.end())
        return;
    for (const auto& [key, raw] : found->second.members)
    {
        w.key(key);
        w.raw(raw);
    }
}

void ExtrasMap::forget(std::string_view path)
{
    String below(path, allocator_);
    below.push_back('/');
    for (auto at = kept_.lower_bound(path); at != kept_.end();)
    {
        const std::string_view key = at->first;
        if (key != path && !key.starts_with(below))
            break;
        at = kept_.erase(at);
    }
}

Result<json::Document> parse_blob(std::string_view text, std::string_view what)
{
    auto document = json::parse(text, file_limits());
    if (!document)
    {
        String why(what);
        why.append(" is not a JSON document");
        return fail(Category::storage, why);
    }
    return document;
}

} // namespace detail

MemoryBlobStore::MemoryBlobStore(const Allocator& allocator)
    : allocator_(allocator)
    , blobs_(allocator)
{
}

Result<std::optional<String>> MemoryBlobStore::read(
    std::string_view name, std::size_t max_bytes, const Allocator& allocator)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::scoped_lock lock(mutex_);
    const auto found = blobs_.find(String(name, allocator_));
    if (found == blobs_.end())
        return std::optional<String> {};
    if (found->second.size() > max_bytes)
        return fail(Category::limit, "the blob is larger than the reader takes");
    return std::optional<String>(std::in_place, found->second, allocator);
}

Result<void> MemoryBlobStore::write(std::string_view name, std::string_view bytes)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::scoped_lock lock(mutex_);
    if (failing_)
        return fail(Category::storage, "the blobs are set to fail");
    blobs_.insert_or_assign(String(name, allocator_), String(bytes, allocator_));
    return {};
}

Result<void> MemoryBlobStore::append(std::string_view name, std::string_view bytes)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::scoped_lock lock(mutex_);
    if (failing_)
        return fail(Category::storage, "the blobs are set to fail");
    blobs_.try_emplace(String(name, allocator_)).first->second.append(bytes);
    return {};
}

Result<void> MemoryBlobStore::remove(std::string_view name)
{
    if (!is_blob_name(name))
        return fail(Category::usage, "not a blob's name");
    const std::scoped_lock lock(mutex_);
    if (failing_)
        return fail(Category::storage, "the blobs are set to fail");
    blobs_.erase(String(name, allocator_));
    return {};
}

void MemoryBlobStore::set_failing(bool failing)
{
    const std::scoped_lock lock(mutex_);
    failing_ = failing;
}

Vector<String> MemoryBlobStore::names(const Allocator& allocator) const
{
    Vector<String> out(allocator);
    const std::scoped_lock lock(mutex_);
    for (const auto& [name, bytes] : blobs_)
        out.emplace_back(name);
    return out;
}

Result<DurableSecret> durable_secret(
    BlobStore& blobs, std::string_view name, RandomSource& random, const Allocator& allocator)
{
    DurableSecret out;
    auto held = blobs.read(name, 4096, allocator);
    if (!held)
        return std::unexpected(held.error());
    if (*held)
    {
        auto document = detail::parse_blob(**held, "the secret");
        if (!document)
            return std::unexpected(document.error());
        const json::Value& root = document->root();
        switch (detail::check_schema(root))
        {
            case detail::SchemaCheck::bad:
                return fail(Category::storage, "the secret's file is not one of ours");
            case detail::SchemaCheck::newer:
            {
                // A later version's file: not read, not written over; this run has a secret of its own
                if (auto filled = random.fill(out.secret); !filled)
                    return std::unexpected(filled.error());
                return out;
            }
            case detail::SchemaCheck::current:
                break;
        }
        const json::Value* secret = root.find("secret");
        if (secret != nullptr && secret->is_string() && detail::hex_decode(secret->text(), out.secret))
        {
            out.kept = true;
            // The file's text held the secret in hex, and the parsed document views it: neither stays
            secure_wipe(
                std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>((*held)->data()), (*held)->size()));
            return out;
        }
        return fail(Category::storage, "the secret's file holds no secret");
    }
    if (auto filled = random.fill(out.secret); !filled)
        return std::unexpected(filled.error());
    String text(allocator);
    json::Writer w(text);
    w.begin_object();
    w.key("schema");
    w.number(durable_schema);
    w.key("secret");
    String hex(allocator);
    detail::hex_encode(out.secret, hex);
    w.string(hex);
    w.end_object();
    secure_wipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(hex.data()), hex.size()));
    if (auto saved = blobs.write(name, text); !saved)
        return std::unexpected(saved.error());
    secure_wipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(text.data()), text.size()));
    out.kept = true;
    return out;
}

namespace
{

// The seq an event line carries (`q`), or nothing.
std::optional<std::uint64_t> line_seq(std::string_view line)
{
    auto document = json::parse(line, detail::file_limits());
    if (!document || !document->root().is_object())
        return std::nullopt;
    const json::Value* q = document->root().find("q");
    if (q == nullptr || !q->is_number())
        return std::nullopt;
    return q->to_u64();
}

} // namespace

DurableEventLog::DurableEventLog(
    BlobStore& blobs, std::string_view name, std::size_t slack, const Allocator& allocator)
    : allocator_(allocator)
    , blobs_(&blobs)
    , name_(name, allocator)
    , slack_(std::max<std::size_t>(slack, 1))
    , epoch_(allocator)
    , extras_(allocator)
{
}

Result<std::optional<EventLogContents>> DurableEventLog::load(const Allocator& allocator)
{
    const std::scoped_lock lock(mutex_);
    state_    = DurableState::nothing;
    size_     = 0;
    floor_    = 0;
    auto held = blobs_->read(name_, detail::blob_limit, allocator_);
    // A journal beyond what a reader takes can never be loaded: it is dropped, and the server starts a
    // new epoch over it (its clients resynchronise) instead of failing every start for good
    if (!held && held.error().category() == Category::limit)
        return std::optional<EventLogContents> {};
    if (!held)
        return std::unexpected(held.error());
    if (!*held)
        return std::optional<EventLogContents> {};
    const std::string_view text = **held;
    size_                       = text.size();
    const std::size_t newline   = text.find('\n');
    // A header with no newline after it is a first write that a crash cut: nothing was kept
    if (newline == std::string_view::npos)
        return std::optional<EventLogContents> {};

    auto header = detail::parse_blob(text.substr(0, newline), "the event log's header");
    if (!header)
        return std::unexpected(header.error());
    const json::Value& root = header->root();
    switch (detail::check_schema(root))
    {
        case detail::SchemaCheck::bad:
            return fail(Category::storage, "the event log is not one of ours");
        case detail::SchemaCheck::newer:
            state_ = DurableState::newer;
            return std::optional<EventLogContents> {};
        case detail::SchemaCheck::current:
            break;
    }
    const json::Value* epoch = root.find("epoch");
    const json::Value* floor = root.find("floor");
    const auto floor_number  = floor != nullptr && floor->is_number() ? floor->to_u64() : std::nullopt;
    if (epoch == nullptr || !epoch->is_string() || !floor_number)
        return fail(Category::storage, "the event log's header has no epoch and floor");

    EventLogContents out(allocator);
    out.epoch.assign(epoch->text());
    out.floor = *floor_number;
    floor_    = out.floor;
    epoch_.assign(epoch->text());
    extras_.clear();
    {
        const std::array<std::string_view, 3> known { "schema", "epoch", "floor" };
        String raw(allocator_);
        json::Writer w(raw);
        w.begin_object();
        for (const json::Member& member : root.members())
        {
            if (std::ranges::find(known, member.key) != known.end())
                continue;
            w.key(member.key);
            w.value(member.value);
        }
        w.end_object();
        // Keep the members between the braces
        if (raw.size() > 2)
            extras_.assign(raw, 1, raw.size() - 2);
    }
    state_ = DurableState::loaded;

    // The events: one per line; a last line cut short by a crash (no newline, or not a document) goes
    std::size_t at     = newline + 1;
    bool healed        = false;
    std::uint64_t last = out.floor;
    while (at < text.size())
    {
        const std::size_t end = text.find('\n', at);
        if (end == std::string_view::npos)
        {
            healed = true;
            break;
        }
        const std::string_view line = text.substr(at, end - at);
        const auto seq              = line_seq(line);
        if (!seq || *seq <= last)
        {
            // Not an event, or out of order: what follows cannot be trusted either
            healed = true;
            break;
        }
        last = *seq;
        out.lines.emplace_back(line);
        at = end + 1;
    }
    if (healed)
    {
        Vector<std::string_view> views(allocator_);
        for (const String& line : out.lines)
            views.emplace_back(line);
        if (auto saved = write_whole(out.epoch, out.floor, views); !saved)
            return std::unexpected(saved.error());
    }
    trimmed_ = 0;
    return std::optional<EventLogContents>(std::move(out));
}

Result<void> DurableEventLog::write_whole(
    std::string_view epoch, std::uint64_t floor, std::span<const std::string_view> lines)
{
    String text(allocator_);
    {
        json::Writer w(text);
        w.begin_object();
        w.key("schema");
        w.number(durable_schema);
        w.key("epoch");
        w.string(epoch);
        w.key("floor");
        w.number(floor);
        w.end_object();
    }
    // The keys this version does not know come back after the ones it does
    if (!extras_.empty())
    {
        text.pop_back();
        text.push_back(',');
        text.append(extras_);
        text.push_back('}');
    }
    text.push_back('\n');
    for (const std::string_view line : lines)
    {
        text.append(line);
        text.push_back('\n');
    }
    if (auto saved = blobs_->write(name_, text); !saved)
        return saved;
    size_  = text.size();
    floor_ = floor;
    return {};
}

Result<void> DurableEventLog::reset(
    std::string_view epoch, std::uint64_t floor, std::span<const String> lines)
{
    const std::scoped_lock lock(mutex_);
    if (state_ == DurableState::newer)
        return fail(Category::storage, "the event log was written by a later version");
    Vector<std::string_view> views(allocator_);
    for (const String& line : lines)
        views.emplace_back(line);
    epoch_.assign(epoch);
    if (auto saved = write_whole(epoch, floor, views); !saved)
        return saved;
    state_   = DurableState::loaded;
    trimmed_ = 0;
    return {};
}

Result<void> DurableEventLog::append(std::string_view line)
{
    const std::scoped_lock lock(mutex_);
    if (state_ == DurableState::newer)
        return fail(Category::storage, "the event log was written by a later version");
    String text(line, allocator_);
    text.push_back('\n');
    // A journal that would pass what `load` takes is compacted first, so that it never becomes unreadable
    if (size_ + text.size() > detail::blob_limit)
    {
        if (auto saved = compact(floor_); !saved)
            return saved;
        if (size_ + text.size() > detail::blob_limit)
            return fail(Category::limit, "the event log is full");
    }
    // An append that failed may have left part of its line: the journal is written whole again before the
    // next line, or that line would be glued to the cut one and `load` would drop it with everything after
    if (torn_)
    {
        if (auto saved = compact(floor_); !saved)
            return saved;
        torn_ = false;
    }
    if (auto saved = blobs_->append(name_, text); !saved)
    {
        torn_ = true;
        return saved;
    }
    size_ += text.size();
    return {};
}

Result<void> DurableEventLog::trim(std::uint64_t floor)
{
    const std::scoped_lock lock(mutex_);
    if (state_ == DurableState::newer)
        return {};
    floor_ = std::max(floor_, floor);
    if (++trimmed_ < slack_)
        return {};
    return compact(floor);
}

Result<void> DurableEventLog::compact(std::uint64_t floor)
{
    auto held = blobs_->read(name_, detail::blob_limit, allocator_);
    if (!held)
        return std::unexpected(held.error());
    if (!*held)
        return {};
    const std::string_view text = **held;
    const std::size_t newline   = text.find('\n');
    if (newline == std::string_view::npos)
        return {};
    Vector<std::string_view> kept(allocator_);
    std::size_t at = newline + 1;
    while (at < text.size())
    {
        const std::size_t end = text.find('\n', at);
        if (end == std::string_view::npos)
            break;
        const std::string_view line = text.substr(at, end - at);
        const auto seq              = line_seq(line);
        if (seq && *seq > floor)
            kept.push_back(line);
        at = end + 1;
    }
    if (auto saved = write_whole(epoch_, floor, kept); !saved)
        return saved;
    trimmed_ = 0;
    return {};
}

} // namespace lantern
