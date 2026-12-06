// The server core (SPEC.md § 2.4, § 5.2): the routes' table, the dispatch of a
// request, creating a server. The routes themselves are in server_*.cpp.
#include <lantern/server.hpp>

#include <array>

#include <lantern/client.hpp>

#include "server_internal.hpp"

namespace lantern
{

using detail::Answer;
using detail::ProblemError;
using detail::ServerState;

namespace
{

struct Route
{
    enum class Kind : std::uint8_t
    {
        none,
        apps,
        missing,
        file,
        changes,
        titles,
        title_changes,
        title,
        media,
        sections,
        homebrew_list,
        homebrew_updates,
        homebrew,
        cheats,
        cheat,
        saves,
        save_post,
        upload_open,
        save,
        upload,
        pairing_start,
        pairing_poll,
        requests,
        request,
        admin,
        events,
        sync_all,
        sync_collection,
        grant,
        chunks,
    };
    Kind kind = Kind::none;
    std::string_view allowed; // the methods it takes
    std::string_view
        name; // the file's, the pairing's poll address, a title's, an upload's, an admin resource
    std::string_view second; // a save's id, an admin resource's name or id
};

// <base>/v1/<rest>: the route it names, if this server has one.
Route route_of(std::string_view rest) noexcept
{
    std::array<std::string_view, 3> segments;
    std::size_t count = 0;
    while (true)
    {
        const std::size_t slash = rest.find('/');
        if (count == segments.size())
            return {};
        segments[count++] = rest.substr(0, slash);
        if (slash == std::string_view::npos)
            break;
        rest.remove_prefix(slash + 1);
    }
    if (count == 1 && segments[0] == "apps")
        return { Route::Kind::apps, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "apps" && segments[1] == "missing")
        return { Route::Kind::missing, "POST", {}, {} };
    if (count == 2 && segments[0] == "files" && !segments[1].empty())
        return { Route::Kind::file, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "changes")
        return { Route::Kind::changes, "GET, HEAD", {}, {} };
    if (count == 1 && segments[0] == "titles")
        return { Route::Kind::titles, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "titles" && segments[1] == "changes")
        return { Route::Kind::title_changes, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "titles" && !segments[1].empty())
        return { Route::Kind::title, "GET, HEAD", segments[1], {} };
    if (count == 2 && segments[0] == "media" && !segments[1].empty())
        return { Route::Kind::media, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "sections")
        return { Route::Kind::sections, "GET, HEAD", {}, {} };
    if (count == 1 && segments[0] == "homebrew")
        return { Route::Kind::homebrew_list, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "homebrew" && segments[1] == "updates")
        return { Route::Kind::homebrew_updates, "POST", {}, {} };
    if (count == 2 && segments[0] == "homebrew" && !segments[1].empty())
        return { Route::Kind::homebrew, "GET, HEAD", segments[1], {} };
    if (count == 1 && segments[0] == "cheats")
        return { Route::Kind::cheats, "GET, HEAD, POST", {}, {} };
    if (count == 2 && segments[0] == "cheats" && !segments[1].empty())
        return { Route::Kind::cheat, "GET, HEAD, PUT, DELETE", segments[1], {} };
    if (count == 1 && segments[0] == "saves")
        return { Route::Kind::saves, "GET, HEAD", {}, {} };
    if (count == 2 && segments[0] == "saves" && !segments[1].empty())
        return { Route::Kind::save_post, "POST", segments[1], {} };
    if (count == 3 && segments[0] == "saves" && !segments[1].empty() && segments[2] == "uploads")
        return { Route::Kind::upload_open, "POST", segments[1], {} };
    if (count == 3 && segments[0] == "saves" && !segments[1].empty() && !segments[2].empty())
        return { Route::Kind::save, "GET, HEAD, DELETE", segments[1], segments[2] };
    if (count == 2 && segments[0] == "uploads" && !segments[1].empty())
        return { Route::Kind::upload, "HEAD, PATCH, DELETE", segments[1], {} };
    if (count == 1 && segments[0] == "events")
        return { Route::Kind::events, "GET", {}, {} };
    if (count == 1 && segments[0] == "sync")
        return { Route::Kind::sync_all, "GET, HEAD, DELETE", {}, {} };
    if (count == 2 && segments[0] == "sync" && !segments[1].empty())
        return { Route::Kind::sync_collection, "GET, HEAD, PATCH, DELETE", segments[1], {} };
    if (count == 3 && segments[0] == "grants" && segments[1] == "sha256" && !segments[2].empty())
        return { Route::Kind::grant, "GET, HEAD", segments[2], {} };
    if (count == 3 && segments[0] == "chunks" && segments[1] == "sha256" && !segments[2].empty())
        return { Route::Kind::chunks, "GET, HEAD", segments[2], {} };
    if (count == 1 && segments[0] == "pairing")
        return { Route::Kind::pairing_start, "POST", {}, {} };
    if (count == 2 && segments[0] == "pairing" && !segments[1].empty())
        return { Route::Kind::pairing_poll, "GET", segments[1], {} };
    if (count == 1 && segments[0] == "requests")
        return { Route::Kind::requests, "GET, HEAD, POST", {}, {} };
    if (count == 2 && segments[0] == "requests" && !segments[1].empty())
        return { Route::Kind::request, "DELETE", segments[1], {} };
    if (segments[0] == "admin" && (count == 2 || (count == 3 && !segments[2].empty())))
    {
        const std::string_view methods = detail::admin_methods(segments[1], count == 3);
        if (!methods.empty())
            return { Route::Kind::admin, methods, segments[1],
                count == 3 ? segments[2] : std::string_view {} };
    }
    return {};
}

bool is_saves_route(Route::Kind kind) noexcept
{
    return kind == Route::Kind::saves || kind == Route::Kind::save_post || kind == Route::Kind::upload_open
        || kind == Route::Kind::save || kind == Route::Kind::upload;
}

bool takes(std::string_view allowed, std::string_view method) noexcept
{
    while (!allowed.empty())
    {
        const std::size_t comma = allowed.find(',');
        if (detail::trim(allowed.substr(0, comma)) == method)
            return true;
        allowed = comma == std::string_view::npos ? std::string_view {} : allowed.substr(comma + 1);
    }
    return false;
}

Answer route(const ServerState& state, const ServerRequest& request)
{
    // § 2.4: a parameter given twice is a 400
    for (std::size_t i = 0; i < request.query.size(); ++i)
    {
        for (std::size_t j = 0; j < i; ++j)
        {
            if (request.query[i].name == request.query[j].name)
                return std::unexpected(detail::bad_request(state, "Each query parameter is given once."));
        }
    }
    const std::string_view path = request.path;
    const std::string_view base = state.base;
    if (detail::is_approval_path(state, path))
        return detail::approval_page(state, request);
    const bool shake = path == "/.well-known/lantern"
        || (path.starts_with(base)
            && (path.substr(base.size()) == "/v1" || path.substr(base.size()) == "/v1/"));
    if (shake)
    {
        const auto caller = detail::identify(state, request);
        if (!caller)
            return std::unexpected(caller.error());
        if (auto refused = detail::check_request_signature(state, request, *caller))
            return std::unexpected(std::move(*refused));
        if (request.method != "GET" && request.method != "HEAD")
            return std::unexpected(detail::method_not_allowed(state, "GET, HEAD"));
        return detail::handshake(state, request, *caller);
    }
    String prefix(base, state.allocator);
    prefix.append("/v1/");
    if (!path.starts_with(prefix))
        return std::unexpected(detail::not_found(state, "No such route on this server."));
    const Route chosen = route_of(path.substr(prefix.size()));
    if (chosen.kind == Route::Kind::none)
        return std::unexpected(detail::not_found(state, "No such route on this server."));
    const bool pairing
        = chosen.kind == Route::Kind::pairing_start || chosen.kind == Route::Kind::pairing_poll;
    if (pairing && state.accounts == nullptr)
        return std::unexpected(detail::not_found(state, "This server does not offer it."));
    // The families a library offers, or not (§ 4.2)
    bool offered = true;
    switch (chosen.kind)
    {
        case Route::Kind::changes:
            // With `wait`, a long poll of the events, which a library with no journal gives too (§ 18.3)
            offered = state.library->journal() != nullptr || (state.events && request.param("wait"));
            break;
        case Route::Kind::events:
            offered = state.events;
            break;
        case Route::Kind::titles:
        case Route::Kind::title_changes:
        case Route::Kind::title:
        case Route::Kind::media:
            offered = state.library->offers_titles();
            break;
        case Route::Kind::sections:
            offered = state.library->offers_sections();
            break;
        case Route::Kind::homebrew_list:
        case Route::Kind::homebrew_updates:
        case Route::Kind::homebrew:
            offered = state.library->offers_homebrew();
            break;
        case Route::Kind::cheats:
        case Route::Kind::cheat:
            offered = state.library->offers_cheats();
            break;
        case Route::Kind::saves:
        case Route::Kind::save_post:
        case Route::Kind::upload_open:
        case Route::Kind::save:
        case Route::Kind::upload:
            offered = state.saves != nullptr;
            break;
        case Route::Kind::requests:
        case Route::Kind::request:
            offered = state.requests != nullptr;
            break;
        case Route::Kind::admin:
            offered = state.admin && (chosen.name != "requests" || state.requests != nullptr);
            break;
        case Route::Kind::sync_all:
        case Route::Kind::sync_collection:
            offered = state.sync != nullptr;
            break;
        case Route::Kind::grant:
            offered = state.peers;
            break;
        case Route::Kind::chunks:
            offered = state.deltas;
            break;
        default:
            break;
    }
    if (!offered)
        return std::unexpected(detail::not_found(state, "This server does not offer it."));
    // A server that takes no cheat set writes answers 405 to a write (§ 10)
    const bool cheat_route = chosen.kind == Route::Kind::cheats || chosen.kind == Route::Kind::cheat;
    const std::string_view allowed
        = cheat_route && !state.library->writes_cheats() ? std::string_view { "GET, HEAD" } : chosen.allowed;
    const auto caller = detail::identify(state, request);
    if (!caller)
        return std::unexpected(caller.error());
    // A request held and asked again was checked the first time: its nonce is taken once (L-5.4-9)
    if (!request.resumed)
    {
        if (auto refused = detail::check_request_signature(state, request, *caller))
            return std::unexpected(std::move(*refused));
    }
    if (!takes(allowed, request.method))
        return std::unexpected(detail::method_not_allowed(state, allowed));
    if (!pairing)
    {
        // Whoever reaches the server may ask to pair; the library asks for its scope (§ 5.1), the
        // cheat sets for theirs (writing: another)
        const bool reading     = request.method == "GET" || request.method == "HEAD";
        std::string_view scope = "library";
        if (cheat_route)
            scope = reading ? "cheats" : "cheats.write";
        if (is_saves_route(chosen.kind))
            scope = "saves";
        if (chosen.kind == Route::Kind::requests || chosen.kind == Route::Kind::request)
            scope = "requests";
        if (chosen.kind == Route::Kind::admin)
            scope = "admin";
        if (chosen.kind == Route::Kind::sync_all || chosen.kind == Route::Kind::sync_collection)
            scope = reading ? "sync.read" : "sync.write";
        // The events are for whoever may read one kind of them (§ 18.2)
        const bool long_poll = chosen.kind == Route::Kind::changes && state.events && request.param("wait");
        if (chosen.kind == Route::Kind::events || long_poll)
        {
            if (auto refused = detail::check_events(state, *caller))
                return std::unexpected(std::move(*refused));
        }
        else if (auto refused = detail::check_scope(state, *caller, scope))
        {
            return std::unexpected(std::move(*refused));
        }
    }
    // A body the adapter left unread (too large to buffer) is for the uploads alone
    if (request.stream != nullptr && chosen.kind != Route::Kind::save_post
        && chosen.kind != Route::Kind::upload)
        return std::unexpected(
            detail::make_problem(state, 413, Code::too_large, "That body is larger than this route takes."));
    switch (chosen.kind)
    {
        case Route::Kind::apps:
            return detail::apps_route(state, request, *caller);
        case Route::Kind::missing:
            return detail::missing_route(state, request, *caller);
        case Route::Kind::file:
            return detail::file_route(state, request, *caller, chosen.name);
        case Route::Kind::changes:
            return detail::changes_route(state, request, *caller);
        case Route::Kind::titles:
            return detail::titles_route(state, request, *caller);
        case Route::Kind::title_changes:
            return detail::title_changes_route(state, request, *caller);
        case Route::Kind::title:
            return detail::title_route(state, request, *caller, chosen.name);
        case Route::Kind::media:
            return detail::media_route(state, request, *caller, chosen.name);
        case Route::Kind::sections:
            return detail::sections_route(state, request, *caller);
        case Route::Kind::homebrew_list:
            return detail::homebrew_list_route(state, request, *caller);
        case Route::Kind::homebrew_updates:
            return detail::homebrew_updates_route(state, request, *caller);
        case Route::Kind::homebrew:
            return detail::homebrew_route(state, request, *caller, chosen.name);
        case Route::Kind::cheats:
            return request.method == "POST" ? detail::cheat_post_route(state, request, *caller)
                                            : detail::cheats_route(state, request, *caller);
        case Route::Kind::cheat:
            if (request.method == "PUT" || request.method == "DELETE")
                return detail::cheat_write_route(state, request, *caller, chosen.name);
            return detail::cheat_text_route(state, request, *caller, chosen.name);
        case Route::Kind::saves:
            return detail::saves_route(state, request, *caller);
        case Route::Kind::save_post:
            return detail::save_post_route(state, request, *caller, chosen.name);
        case Route::Kind::upload_open:
            return detail::upload_open_route(state, request, *caller, chosen.name);
        case Route::Kind::save:
            return detail::save_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::upload:
            return detail::upload_route(state, request, *caller, chosen.name);
        case Route::Kind::requests:
            return detail::requests_route(state, request, *caller);
        case Route::Kind::request:
            return detail::request_route(state, request, *caller, chosen.name);
        case Route::Kind::admin:
            return detail::admin_route(state, request, *caller, chosen.name, chosen.second);
        case Route::Kind::events:
            return detail::events_route(state, request, *caller);
        case Route::Kind::sync_all:
            return detail::sync_route(state, request, *caller, {}, true);
        case Route::Kind::sync_collection:
            return detail::sync_route(state, request, *caller, chosen.name, false);
        case Route::Kind::grant:
            return detail::grant_route(state, request, *caller, chosen.name);
        case Route::Kind::chunks:
            return detail::chunks_route(state, request, *caller, chosen.name);
        case Route::Kind::pairing_start:
            return detail::pairing_start(state, request);
        case Route::Kind::pairing_poll:
            return detail::pairing_poll(state, request, chosen.name);
        case Route::Kind::none:
            break;
    }
    return std::unexpected(detail::not_found(state, "No such route on this server."));
}

} // namespace

Result<Server> Server::create(Library& library, const ServerOptions& options, RandomSource& random,
    Clock& clock, const Allocator& allocator)
{
    if (!is_valid_server_uid(options.uid))
        return fail(Category::usage, "uid is a UUID of version 4 or 7, in lower case (SPEC.md 4.2)");
    if (options.name.empty() || options.name.size() > 512)
        return fail(Category::usage, "name is 1 to 512 bytes");
    if (!options.base.starts_with('/'))
        return fail(Category::usage, "base is a path, such as /api/lantern");
    if (options.hsts_max_age < 15552000)
        return fail(
            Category::usage, "hsts_max_age is 15552000 seconds (six months) or more (SPEC.md 2, L-2-11)");
    if (options.page_limit < 1 || options.page_limit > 1000 || options.default_page_size < 1)
        return fail(Category::usage, "page_limit is 1 to 1000 (SPEC.md 13), default_page_size at least 1");
    if (options.cursor_lifetime < 1)
        return fail(Category::usage, "cursor_lifetime is at least a second");
    if (options.scheme != "https" && options.scheme != "http")
        return fail(Category::usage, "scheme is https or http");
    for (const std::string_view origin : options.cors_origins)
    {
        if (origin != "*" && !detail::is_cors_origin(origin))
            return fail(Category::usage, "cors_origins: an origin (https://app.example.org) or *");
    }
    if (options.accounts == nullptr)
    {
        if (options.require_auth || options.bound_only)
            return fail(Category::usage, "require_auth and bound_only need accounts");
    }
    else
    {
        if (options.skew < 60 || options.skew > 900)
            return fail(Category::usage, "skew is 60 to 900 seconds (SPEC.md 5.4)");
        if (options.pairing_interval < 1 || options.pairing_interval > 60)
            return fail(Category::usage, "pairing_interval is 1 to 60 seconds (SPEC.md 5.2)");
        if (options.pairing_expires < 1 || options.pairing_expires > 600)
            return fail(
                Category::usage, "pairing_expires is 1 to 600 seconds: a code lives 10 minutes at most");
        if (options.pairing_requests < 1 || options.pairing_window < 1 || options.invitation_attempts < 1
            || options.invitation_window < 1 || options.nonce_limit < 1)
            return fail(Category::usage, "the pairing limits and the nonce limit are at least 1");
        if (!options.verify.starts_with('/')
            && !(options.verify.starts_with("https://") || options.verify.starts_with("http://")))
            return fail(Category::usage, "verify is a path of this server or an absolute URL");
        if (options.verify.find_first_of(" \t\r\n\"<>") != std::string_view::npos)
            return fail(Category::usage, "verify holds a character a URL does not");
    }

    if (options.saves != nullptr)
    {
        const SaveLimits& limits = options.save_limits;
        if (options.accounts == nullptr)
            return fail(Category::usage, "saves need accounts: a backup belongs to one");
        if (limits.body < 1 || limits.body > limits.size || limits.size > detail::max_safe_integer
            || limits.kept < 1 || limits.chunk < 1 || limits.upload_hours < 1
            || limits.uploads_per_account < 1 || limits.uploads_total < 1 || limits.upload_bytes < 1)
            return fail(Category::usage,
                "save_limits: 1 <= body <= size; chunk, kept, upload_hours, uploads_per_account, "
                "uploads_total "
                "and upload_bytes at least 1");
    }

    if (options.requests != nullptr && options.accounts == nullptr)
        return fail(Category::usage, "requests need accounts: a request belongs to one");

    if (options.sync != nullptr)
    {
        if (options.accounts == nullptr)
            return fail(Category::usage, "sync needs accounts: its data belongs to one");
        if (options.sync->item_limit() < 1 || options.sync->item_limit() > 100000)
            return fail(Category::usage, "limits.sync_items is 1 to 100000 (SPEC.md 13)");
    }
    if (options.grant_seed && (options.grant_lifetime < 1 || options.grant_lifetime > 900))
        return fail(Category::usage, "grant_lifetime is 1 to 900 seconds (SPEC.md 19.3)");

    if (options.events
        && (options.heartbeat < 5 || options.heartbeat > 60 || options.event_streams < 1
            || options.wait_limit < 30 || options.wait_limit > 300 || options.events_kept < 1
            || options.events_kept > 1'000'000 || options.stream_lifetime < 60))
        return fail(Category::usage,
            "events: heartbeat 5 to 60 s, event_streams 1 or more, wait_limit 30 to 300 s (SPEC.md 18.4), "
            "events_kept 1 to 1000000, stream_lifetime 60 s or more");

    auto state = std::allocate_shared<ServerState>(
        std::pmr::polymorphic_allocator<ServerState>(allocator), allocator);
    state->library  = &library;
    state->clock    = &clock;
    state->random   = &random;
    state->accounts = options.accounts;
    state->uid.assign(options.uid);
    state->name.assign(options.name);
    state->base.assign(options.base);
    while (state->base.ends_with('/'))
        state->base.pop_back();
    state->scheme.assign(options.scheme);
    state->software_name.assign(options.software_name);
    state->software_version.assign(options.software_version);
    state->motd.assign(options.motd);
    for (const std::string_view origin : options.cors_origins)
    {
        state->cors_origins.emplace_back(origin);
        state->cors_any = state->cors_any || origin == "*";
    }
    state->hsts              = options.hsts;
    state->compression       = options.compression;
    state->compression_min   = options.compression_min;
    state->hsts_max_age      = options.hsts_max_age;
    state->page_limit        = options.page_limit;
    state->default_page_size = options.default_page_size;
    state->cursor_lifetime   = options.cursor_lifetime;
    state->require_auth      = options.require_auth;
    state->bound_only        = options.bound_only;
    state->skew              = options.skew;
    state->nonce_limit       = options.nonce_limit;
    state->verify.assign(options.verify);
    state->spki                = options.spki;
    state->token_lifetime      = options.token_lifetime;
    state->pairing_interval    = options.pairing_interval;
    state->pairing_expires     = options.pairing_expires;
    state->pairing_requests    = options.pairing_requests;
    state->pairing_window      = options.pairing_window;
    state->invitation_attempts = options.invitation_attempts;
    state->invitation_window   = options.invitation_window;
    state->saves               = options.saves;
    state->save_limits         = options.save_limits;
    state->encrypted_saves     = options.saves != nullptr && options.encrypted_saves;
    state->requests            = options.requests;
    state->sync                = options.sync;
    if (options.grant_seed)
    {
        state->peers          = true;
        state->grant_seed     = *options.grant_seed;
        state->grant_public   = ed25519_public_key(*options.grant_seed);
        state->grant_lifetime = options.grant_lifetime;
    }
    state->deltas = options.deltas;
    state->admin  = options.accounts != nullptr && options.admin && options.accounts->administers();
    if (options.secret)
    {
        state->secret = *options.secret;
    }
    else if (auto filled = random.fill(state->secret); !filled)
    {
        return std::unexpected(filled.error());
    }
    state->auto_settle = options.settle_requests && options.requests != nullptr;
    if (options.events)
    {
        state->events          = true;
        state->heartbeat       = options.heartbeat;
        state->event_streams   = options.event_streams;
        state->wait_limit      = options.wait_limit;
        state->stream_lifetime = options.stream_lifetime;
        state->hub.keep        = options.events_kept;
        state->event_log       = options.event_log;
        // The epoch changes with the process unless the log keeps it: an id of another epoch is too old
        if (auto opened = detail::open_event_log(*state, random); !opened)
            return std::unexpected(opened.error());
    }
    if (state->events || state->auto_settle)
    {
        library.observe(state.get());
        state->observing = true;
    }
    // The library may have changed while the server was down
    detail::note_library_changed(*state);
    return Server(std::move(state));
}

std::string_view Server::base() const noexcept
{
    return state_->base;
}

ServerResponse Server::handle(const ServerRequest& request) const
{
    const ServerState& state = *state_;
    detail::settle_if_pending(state);
    Answer answer = request.method == "OPTIONS" && detail::is_cors_route(state, request.path)
        ? detail::preflight(state, request)
        : route(state, request);
    ServerResponse response
        = answer ? std::move(*answer) : detail::problem_response(state, request, answer.error());
    detail::add_cors_headers(state, request, response);
    detail::add_hsts_header(state, request, response);
    return response;
}

} // namespace lantern
