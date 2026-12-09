#include <lantern/variants.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <tuple>

namespace lantern
{

namespace
{

const App* address(const App& app) noexcept
{
    return &app;
}

const App* address(const App* app) noexcept
{
    return app;
}

template <class Apps> bool included_in(const App& app, Apps installed) noexcept
{
    if (app.type != "update")
        return false;
    return std::ranges::any_of(installed,
        [&](const auto& have)
        {
            return std::ranges::any_of(address(have)->includes, [&](const AppInclude& item)
                { return item.app_id == app.app_id && item.version_code >= app.version_code; });
        });
}

bool has(std::span<const std::string_view> words, const String& word) noexcept
{
    return std::ranges::find(words, std::string_view(word)) != words.end();
}

template <class Apps>
InstallDecision decide(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, Apps installed, const Allocator& allocator)
{
    InstallDecision decision(allocator);
    if (!has(formats, app.format))
    {
        String why("format '", allocator);
        why.append(app.format);
        why.push_back('\'');
        decision.reasons.push_back(std::move(why));
    }
    for (const String& token : app.requires_)
    {
        if (has(satisfies, token))
            continue;
        String why("requires '", allocator);
        why.append(token);
        why.push_back('\'');
        decision.reasons.push_back(std::move(why));
    }
    if (included_in(app, installed))
        decision.reasons.emplace_back("already included by an installed app");
    if (!decision.reasons.empty())
        decision.verdict = Install::unavailable;
    return decision;
}

template <class Apps> const App* preferred(Apps variants) noexcept
{
    const App* best = nullptr;
    const auto key  = [](const App& a)
    { return std::tuple<std::size_t, std::uint64_t, std::string_view>(a.requires_.size(), a.size, a.id); };
    for (const auto& item : variants)
    {
        const App& app = *address(item);
        if (best == nullptr || key(app) < key(*best))
            best = &app;
    }
    return best;
}

} // namespace

bool included(const App& app, std::span<const App> installed) noexcept
{
    return included_in(app, installed);
}

bool included(const App& app, std::span<const App* const> installed) noexcept
{
    return included_in(app, installed);
}

InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App> installed, const Allocator& allocator)
{
    return decide(app, formats, satisfies, installed, allocator);
}

InstallDecision install_decision(const App& app, std::span<const std::string_view> formats,
    std::span<const std::string_view> satisfies, std::span<const App* const> installed,
    const Allocator& allocator)
{
    return decide(app, formats, satisfies, installed, allocator);
}

const App* prefer_variant(std::span<const App> variants) noexcept
{
    return preferred(variants);
}

const App* prefer_variant(std::span<const App* const> variants) noexcept
{
    return preferred(variants);
}

Vector<NupFile> nup_files(std::string_view title, std::string_view app_id, std::int64_t version_code,
    std::uint64_t size, bool fat32, const Allocator& allocator)
{
    std::string suffix(" [");
    suffix.append(app_id);
    suffix.append("][v");
    suffix.append(std::to_string(version_code));
    suffix.append("].nup");
    const bool split         = fat32 && size > nup_part;
    const std::size_t budget = 255 - suffix.size() - (split ? 4U : 0U);

    // The title without what a file system forbids; the bytes of a multi-byte character are all above 0x7f
    std::string name;
    for (const char c : title)
    {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 0x20 || byte == 0x7f || std::string_view("/\\:\"*?<>|").find(c) != std::string_view::npos)
            continue;
        name.push_back(c);
    }
    const auto trim = [](std::string& text)
    {
        while (!text.empty() && (text.back() == ' ' || text.back() == '.'))
            text.pop_back();
        const auto first = text.find_first_not_of(" .");
        text.erase(0, first == std::string::npos ? text.size() : first);
    };
    trim(name);
    while (name.size() > budget)
    {
        // A whole character at a time: its continuation bytes, then its lead (or the ASCII byte)
        while (!name.empty() && (static_cast<unsigned char>(name.back()) & 0xC0U) == 0x80U)
            name.pop_back();
        if (!name.empty())
            name.pop_back();
    }
    trim(name);
    if (name.empty())
        name = "game";

    Vector<NupFile> files(allocator);
    const std::string base = "/Games/" + name + suffix;
    if (!split)
    {
        NupFile whole(allocator);
        whole.path.assign(base);
        whole.size = size;
        files.push_back(std::move(whole));
        return files;
    }
    std::uint64_t left = size;
    for (unsigned n = 1; left > 0; ++n)
    {
        const std::uint64_t take = std::min(left, nup_part);
        NupFile part(allocator);
        part.path.assign(base);
        part.path.push_back('.');
        const std::string number = std::to_string(n);
        part.path.append(number.size() < 3 ? std::string(3 - number.size(), '0') : std::string());
        part.path.append(number);
        part.size = take;
        files.push_back(std::move(part));
        left -= take;
    }
    return files;
}

} // namespace lantern
