// The apps (SPEC.md § 6.1, § 6.2): the listing, its sort and its pages.
#include <lantern/server.hpp>

#include <algorithm>
#include <array>

#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ProblemError;
using detail::ServerState;

namespace
{

bool is_word(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32 && text.front() >= 'a' && text.front() <= 'z'
        && std::ranges::all_of(
            text, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; });
}

detail::SortKey sort_key(const App& app, std::string_view sort, const Allocator& allocator)
{
    detail::SortKey key(allocator);
    key.id.assign(app.id);
    if (sort == "added")
        key.major = -detail::parse_time(app.added).value_or(0);
    else if (sort == "release")
        key.major = 1; // the release is a title's (§ 7.1): this server has none, every app is without one
    else
        key.minor = detail::fold(app.name, allocator);
    return key;
}

} // namespace

namespace detail
{

void write_app_json(json::Writer& w, const App& app)
{
    w.begin_object();
    w.key("id");
    w.string(app.id);
    w.key("platform");
    w.string(app.platform);
    w.key("title_id");
    w.string(app.title_id);
    w.key("app_id");
    w.string(app.app_id);
    w.key("type");
    w.string(app.type);
    w.key("version_code");
    w.number(app.version_code);
    if (!app.version_name.empty())
    {
        w.key("version_name");
        w.string(app.version_name);
    }
    if (!app.name.empty())
    {
        w.key("name");
        w.string(app.name);
    }
    w.key("size");
    w.number(app.size);
    w.key("format");
    w.string(app.format);
    if (!app.requires_.empty())
    {
        w.key("requires");
        w.begin_array();
        for (const String& token : app.requires_)
            w.string(token);
        w.end_array();
    }
    if (!app.includes.empty())
    {
        w.key("includes");
        w.begin_array();
        for (const AppInclude& include : app.includes)
            write(w, include);
        w.end_array();
    }
    w.key("sha256");
    const auto hex = to_hex(app.sha256);
    w.string(std::string_view(hex.data(), hex.size()));
    if (!app.added.empty())
    {
        w.key("added");
        w.string(app.added);
    }
    w.key("file");
    w.string(app.file);
    if (!app.atlas.empty())
    {
        w.key("atlas");
        w.string(app.atlas);
    }
    if (app.installed_size)
    {
        w.key("installed_size");
        w.number(*app.installed_size);
    }
    if (!app.mirrors.empty())
    {
        w.key("mirrors");
        w.begin_array();
        for (const Mirror& mirror : app.mirrors)
        {
            w.begin_object();
            w.key("url");
            w.string(mirror.url);
            w.end_object();
        }
        w.end_array();
    }
    if (app.chunks)
    {
        w.key("chunks");
        w.begin_object();
        w.key("url");
        w.string(app.chunks->url);
        w.key("size");
        w.number(app.chunks->size);
        w.key("sha256");
        const auto chunks_hex = to_hex(app.chunks->sha256);
        w.string(std::string_view(chunks_hex.data(), chunks_hex.size()));
        w.end_object();
    }
    w.end_object();
}

// The page of `items` (any order) after the cursor, `size` at most, with its
// `total` and its `next` (§ 6.2).
Answer apps_page(const ServerState& state, const ServerRequest& request, std::span<const App* const> items,
    std::string_view scope, std::string_view sort)
{
    Vector<detail::SortKey> keys(state.allocator);
    keys.reserve(items.size());
    for (const App* app : items)
        keys.push_back(sort_key(*app, sort, state.allocator));
    const auto window = detail::page_window(state, request, keys, scope);
    if (!window)
        return std::unexpected(window.error());

    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("items");
    w.begin_array();
    for (std::size_t i = window->from; i < window->from + window->count; ++i)
        write_app_json(w, *items[window->order[i]]);
    w.end_array();
    w.key("total");
    w.number(static_cast<std::uint64_t>(items.size()));
    w.key("next");
    if (window->next.empty())
        w.null();
    else
        w.string(window->next);
    w.end_object();
    return detail::json_response(state, request, std::move(out));
}

// GET <base>/v1/apps (§ 6.2).
Answer apps_route(const ServerState& state, const ServerRequest& request, const detail::Caller& caller)
{
    const auto platform = detail::platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    const auto cap = detail::CapFilter::of(state, caller);
    if (!cap)
        return std::unexpected(cap.error());
    const std::string_view type     = request.param("type").value_or(std::string_view {});
    const std::string_view title_id = request.param("title_id").value_or(std::string_view {});
    const std::string_view text     = request.param("q").value_or(std::string_view {});
    // A format no app has gives an empty list, never an error (L-6.2-7)
    const std::string_view format = request.param("format").value_or(std::string_view {});
    if (!type.empty() && !is_word(type))
        return std::unexpected(
            detail::bad_request(state, "type is a lower-case word, such as base, update or dlc."));
    if (!title_id.empty() && !is_core_id(title_id))
        return std::unexpected(
            detail::bad_request(state, "title_id is 1 to 128 letters, digits, '.', '_' and '-'."));
    const auto sort = detail::sort_param(state, request);
    if (!sort)
        return std::unexpected(sort.error());

    AppsFilter filter;
    filter.platform = platform->value_or(std::string_view {});
    filter.type     = type;
    filter.format   = format;
    filter.title_id = title_id;
    filter.q        = text;
    auto listed     = state.library->apps(filter, state.allocator);
    if (!listed)
        return std::unexpected(detail::internal_error(state));
    const String needle = detail::fold(text, state.allocator);
    Vector<const App*> kept(state.allocator);
    for (const App& app : *listed)
    {
        if ((platform->has_value() && app.platform != **platform) || (!type.empty() && app.type != type)
            || (!format.empty() && app.format != format) || (!title_id.empty() && app.title_id != title_id)
            || cap->hides_title(app.platform, app.title_id)
            || (!needle.empty() && !detail::fold(app.name, state.allocator).contains(needle)))
            continue;
        kept.push_back(&app);
    }
    // `none` and an empty value differ in a scope as they do for the filter
    const std::array<std::string_view, 8> parts { "apps", platform->has_value() ? "p" : "-", filter.platform,
        type, format, title_id, text, *sort };
    const String scope = detail::scope_of(parts, state.allocator);
    return apps_page(state, request, kept, scope, *sort);
}

} // namespace detail

} // namespace lantern
