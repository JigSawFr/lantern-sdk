// What a device is missing (SPEC.md § 6.3).
#include <lantern/server.hpp>

#include <algorithm>

#include <lantern/missing.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ProblemError;
using detail::ServerState;

namespace
{

bool is_format_word(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 16
        && std::ranges::all_of(text, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); });
}

bool is_requires_word(std::string_view text) noexcept
{
    return !text.empty() && text.size() <= 32 && text.front() != '-'
        && std::ranges::all_of(
            text, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

constexpr std::size_t max_words = 16;

// A client's JSON document bound to a MissingRequest (§ 6.3), after the
// checks of detail::request_document().
std::expected<MissingRequest, ProblemError> read_missing_request(
    const ServerState& state, const ServerRequest& request)
{
    const auto prepared = detail::request_document(state, request);
    if (!prepared)
        return std::unexpected(prepared.error());
    auto bound = read_document<MissingRequest>(prepared->text, known_schema, prepared->options,
        [](BindContext& c, MissingRequest& value) { return bind(c, value); });
    if (!bound || !*bound)
        return std::unexpected(detail::bad_request(
            state, "installed is a list of {app_id, version_code}, want a list of base, update or dlc."));
    return std::move(**bound);
}

} // namespace

namespace detail
{

// POST <base>/v1/apps/missing (§ 6.3).
Answer missing_route(const ServerState& state, const ServerRequest& request, const detail::Caller& caller)
{
    auto document = read_missing_request(state, request);
    if (!document)
        return std::unexpected(std::move(document.error()));
    const auto cap = detail::CapFilter::of(state, caller);
    if (!cap)
        return std::unexpected(cap.error());
    const auto words = [&](const std::optional<Vector<String>>& list, bool (*valid)(std::string_view)) -> bool
    {
        return !list
            || (list->size() <= max_words
                && std::ranges::all_of(*list, [&](const String& word) { return valid(word); }));
    };
    if (!words(document->formats, is_format_word) || !words(document->satisfies, is_requires_word))
        return std::unexpected(detail::bad_request(state,
            "formats and satisfies are arrays of at most 16 words, a format's or a requires token's."));
    const auto platform = detail::platform_param(state, request);
    if (!platform)
        return std::unexpected(platform.error());
    if (!platform->has_value())
        return std::unexpected(
            detail::bad_request(state, "Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3)."));
    if (std::ranges::any_of(
            document->installed, [](const InstalledApp& item) { return !is_core_id(item.app_id); }))
        return std::unexpected(detail::bad_request(state, "installed is a list of {app_id, version_code}."));
    if (document->want.empty()
        || std::ranges::any_of(document->want,
            [](const String& what) { return what != "base" && what != "update" && what != "dlc"; }))
        return std::unexpected(detail::bad_request(state, "want lists base, update or dlc."));
    const auto sort = detail::sort_param(state, request);
    if (!sort)
        return std::unexpected(sort.error());

    AppsFilter filter;
    filter.platform = **platform;
    auto listed     = state.library->apps(filter, state.allocator);
    if (!listed)
        return std::unexpected(detail::internal_error(state));
    Vector<App> ofplatform(state.allocator);
    for (App& app : *listed)
    {
        if (app.platform == **platform && !cap->hides_title(app.platform, app.title_id))
            ofplatform.push_back(std::move(app));
    }
    const Vector<App> found = missing_apps(ofplatform, **platform, *document, state.allocator);
    Vector<const App*> items(state.allocator);
    for (const App& app : found)
        items.push_back(&app);

    // The listing's identity: the platform, what is installed and wanted, the filters, the sort
    Vector<String> texts(state.allocator);
    texts.emplace_back("missing");
    texts.emplace_back(**platform);
    Vector<String> installed(state.allocator);
    for (const InstalledApp& item : document->installed)
    {
        String entry(item.app_id, state.allocator);
        entry.push_back(':');
        entry.append(detail::number_text(item.version_code, state.allocator));
        installed.push_back(std::move(entry));
    }
    std::ranges::sort(installed);
    String joined(state.allocator);
    for (const String& entry : installed)
    {
        joined.append(entry);
        joined.push_back(',');
    }
    texts.push_back(std::move(joined));
    Vector<String> want(document->want, state.allocator);
    std::ranges::sort(want);
    want.erase(std::ranges::unique(want).begin(), want.end());
    String wanted(state.allocator);
    for (const String& entry : want)
    {
        wanted.append(entry);
        wanted.push_back(',');
    }
    texts.push_back(std::move(wanted));
    for (const std::optional<Vector<String>>* list : { &document->formats, &document->satisfies })
    {
        String listed_words(state.allocator);
        if (*list)
        {
            Vector<String> sorted(**list, state.allocator);
            std::ranges::sort(sorted);
            listed_words.push_back('[');
            for (const String& word : sorted)
            {
                listed_words.append(word);
                listed_words.push_back(',');
            }
        }
        else
            listed_words.push_back('-');
        texts.push_back(std::move(listed_words));
    }
    texts.emplace_back(*sort);
    Vector<std::string_view> parts(state.allocator);
    for (const String& text : texts)
        parts.emplace_back(text);
    const String scope = detail::scope_of(parts, state.allocator);
    return detail::apps_page(state, request, items, scope, *sort);
}

} // namespace detail

} // namespace lantern
