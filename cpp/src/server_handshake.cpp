// The handshake (SPEC.md § 4.2).
#include <lantern/server.hpp>

#include <algorithm>
#include <array>

#include <lantern/encoding.hpp>
#include <lantern/profiles.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ProblemError;
using detail::ServerState;

namespace detail
{

// The handshake (§ 4.2) for `caller`.
Answer handshake(const ServerState& state, const ServerRequest& request, const detail::Caller& caller)
{
    auto platforms = state.library->platforms(state.allocator);
    if (!platforms)
        return std::unexpected(detail::internal_error(state));
    Vector<String> served(state.allocator);
    for (String& platform : *platforms)
    {
        if (is_served_platform(platform) && std::ranges::find(served, platform) == served.end())
            served.push_back(std::move(platform));
    }
    std::ranges::sort(served);

    String out(state.allocator);
    json::Writer w(out);
    w.begin_object();
    w.key("schema");
    w.number(known_schema);
    w.key("uid");
    w.string(state.uid);
    w.key("name");
    w.string(state.name);
    if (!state.software_name.empty())
    {
        w.key("software");
        w.begin_object();
        w.key("name");
        w.string(state.software_name);
        w.key("version");
        w.string(state.software_version);
        w.end_object();
    }
    w.key("base");
    w.string(state.base);
    w.key("versions");
    w.begin_array();
    w.number(std::uint64_t { 1 });
    w.end_array();
    w.key("platforms");
    w.begin_array();
    for (const String& platform : served)
        w.string(platform);
    w.end_array();
    if (!state.motd.empty())
    {
        w.key("motd");
        w.string(state.motd);
        w.key("language");
        w.string("en");
    }
    const bool reads_library = !detail::check_library(state, caller).has_value();
    w.key("account");
    w.begin_object();
    if (!caller.name.empty())
    {
        w.key("name");
        w.string(caller.name);
    }
    w.key("state");
    switch (caller.state)
    {
        case detail::Caller::State::anonymous:
            w.string("anonymous");
            break;
        case detail::Caller::State::active:
            w.string("active");
            break;
        case detail::Caller::State::frozen:
            w.string("frozen");
            break;
    }
    w.key("scopes");
    w.begin_array();
    if (caller.state == detail::Caller::State::anonymous)
    {
        // What everyone holds on a server that asks for no token (§ 4.2)
        if (!state.require_auth)
        {
            w.string("library");
            if (state.library->offers_cheats())
                w.string("cheats");
        }
    }
    else
    {
        for (const String& scope : caller.scopes)
            w.string(scope);
    }
    w.end_array();
    if (caller.state != detail::Caller::State::anonymous)
    {
        w.key("bound");
        w.boolean(caller.key.has_value());
        if (caller.rating_cap)
        {
            w.key("rating_cap");
            detail::write_rating_cap(w, *caller.rating_cap);
        }
    }
    w.end_object();
    // Per family, the schema it is written in, or 0: `library` and the
    // families the library offers (titles, changes, sections, homebrew) for a
    // caller who may read it, `cheats` for one with that scope, `saves` and
    // `encrypted_saves` for one with the scope `saves` when there is a store,
    // `requests` for one with that scope when there is a store, `admin` for
    // one with that scope when the account store administers, `events` for
    // one who may read any kind of event when the server offers them, and
    // `pairing` and `signatures` for every caller (§ 4.2, L-4.2-5) when the
    // server has accounts, and `deltas` for one who reads the library when the server offers them; nothing
    // else is here yet
    const bool titles   = reads_library && state.library->offers_titles();
    const bool changes  = reads_library && state.library->journal() != nullptr;
    const bool sections = reads_library && state.library->offers_sections();
    const bool homebrew = reads_library && state.library->offers_homebrew();
    const bool cheats
        = !detail::check_scope(state, caller, "cheats").has_value() && state.library->offers_cheats();
    const bool saves = state.saves != nullptr && !detail::check_scope(state, caller, "saves").has_value();
    const bool requests
        = state.requests != nullptr && !detail::check_scope(state, caller, "requests").has_value();
    const bool admin  = state.admin && !detail::check_scope(state, caller, "admin").has_value();
    const bool events = state.events && !detail::check_events(state, caller).has_value();
    const bool peers  = state.peers && reads_library;
    const bool deltas = state.deltas && reads_library;
    const bool sync   = state.sync != nullptr && !detail::check_scope(state, caller, "sync.read").has_value();
    w.key("features");
    w.begin_object();
    constexpr std::array families { std::string_view { "library" }, std::string_view { "titles" },
        std::string_view { "changes" }, std::string_view { "sections" }, std::string_view { "homebrew" },
        std::string_view { "saves" }, std::string_view { "cheats" }, std::string_view { "requests" },
        std::string_view { "pairing" }, std::string_view { "signatures" }, std::string_view { "admin" },
        std::string_view { "events" }, std::string_view { "peers" }, std::string_view { "sync" },
        std::string_view { "encrypted_saves" }, std::string_view { "deltas" } };
    for (const std::string_view family : families)
    {
        const bool offered = (family == "library" && reads_library) || (family == "titles" && titles)
            || (family == "changes" && changes) || (family == "sections" && sections)
            || (family == "homebrew" && homebrew) || (family == "cheats" && cheats)
            || (family == "saves" && saves) || (family == "encrypted_saves" && saves && state.encrypted_saves)
            || (family == "requests" && requests) || (family == "admin" && admin)
            || (family == "events" && events) || (family == "peers" && peers) || (family == "sync" && sync)
            || (family == "deltas" && deltas)
            || ((family == "pairing" || family == "signatures") && state.accounts != nullptr);
        w.key(family);
        w.number(offered ? known_schema : std::uint64_t { 0 });
    }
    w.end_object();
    if (state.accounts != nullptr)
    {
        w.key("auth");
        w.begin_object();
        w.key("bearer_only");
        w.boolean(!state.bound_only);
        w.key("skew");
        w.number(static_cast<std::uint64_t>(state.skew));
        w.end_object();
    }
    if (state.peers)
    {
        // The same for every caller (L-19.3-3)
        String key(state.allocator);
        base64_encode(state.grant_public, key);
        w.key("peers");
        w.begin_object();
        w.key("key");
        w.string(key);
        w.key("grant_lifetime");
        w.number(static_cast<std::uint64_t>(state.grant_lifetime));
        w.end_object();
    }
    w.key("limits");
    w.begin_object();
    w.key("page_size");
    w.number(static_cast<std::uint64_t>(state.page_limit));
    if (state.sync != nullptr)
    {
        w.key("sync_items");
        w.number(static_cast<std::uint64_t>(state.sync->item_limit()));
    }
    if (state.saves != nullptr)
    {
        w.key("save_body");
        w.number(state.save_limits.body);
        w.key("save_size");
        w.number(state.save_limits.size);
        w.key("saves_kept_per_title");
        w.number(static_cast<std::uint64_t>(state.save_limits.kept));
    }
    if (state.events)
    {
        w.key("heartbeat");
        w.number(static_cast<std::uint64_t>(state.heartbeat));
        w.key("event_streams");
        w.number(static_cast<std::uint64_t>(state.event_streams));
        w.key("wait");
        w.number(static_cast<std::uint64_t>(state.wait_limit));
    }
    w.end_object();
    w.end_object();
    return detail::json_response(state, request, std::move(out));
}

} // namespace detail

} // namespace lantern
