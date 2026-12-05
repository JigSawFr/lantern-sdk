/* The requests for games (§ 11) of a server, through the C API (lantern_server_*): the app's callbacks over
 * its own store and the library's, in memory; what an account asks, repeats and withdraws, what an
 * administrator lists and decides, what is not offered is not, and a failing callback is told. Every name
 * here is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define KEPT_MAX 8
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define NOOR "et_noor-0123456789abcdef0123456789abcdef"

typedef struct kept_request
{
    bool used;
    char id[40];
    char user[40];
    char platform[16];
    char title_id[40];
    char name[40];
    char status[16];
    char reason[64];
    int64_t created;
    int64_t updated;
} kept_request;

typedef struct store_state
{
    kept_request kept[KEPT_MAX];
    int added;
    int decided;
    int removed;
    int forgotten;
    int released;
    lantern_status failing;
} store_state;

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status no_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)user;
    (void)filter;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status no_file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)name;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static bool same(const char* kept, lantern_str given)
{
    return strlen(kept) == given.size && (given.size == 0 || memcmp(kept, given.data, given.size) == 0);
}

static lantern_status put(lantern_request_sink* sink, const kept_request* r)
{
    lantern_request_info info = LANTERN_INIT(lantern_request_info);
    info.id                   = r->id;
    info.user                 = r->user;
    info.platform             = r->platform;
    info.title_id             = r->title_id;
    info.name                 = r->name;
    info.status               = r->status;
    info.created              = r->created;
    info.updated              = r->updated;
    info.reason               = r->reason;
    return lantern_request_sink_add(sink, &info);
}

static lantern_status fail_if_asked(store_state* state, lantern_error* error)
{
    if (state->failing == LANTERN_OK)
        return LANTERN_OK;
    lantern_error_set(error, state->failing, "the database is down");
    return state->failing;
}

static lantern_status cb_requests(
    void* user, lantern_str account, lantern_request_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->kept[i].used && (account.size == 0 || same(state->kept[i].user, account)))
            if (put(sink, &state->kept[i]) != LANTERN_OK)
                return LANTERN_ERROR_USAGE;
    return LANTERN_OK;
}

static lantern_status cb_request(void* user, lantern_str id, lantern_request_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->kept[i].used && same(state->kept[i].id, id))
            return put(sink, &state->kept[i]);
    return LANTERN_OK;
}

static lantern_status cb_add(void* user, const lantern_request_info* request, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        if (state->kept[i].used)
            continue;
        kept_request* r = &state->kept[i];
        r->used         = true;
        snprintf(r->id, sizeof(r->id), "%s", request->id);
        snprintf(r->user, sizeof(r->user), "%s", request->user);
        snprintf(r->platform, sizeof(r->platform), "%s", request->platform);
        snprintf(r->title_id, sizeof(r->title_id), "%s", request->title_id);
        snprintf(r->name, sizeof(r->name), "%s", request->name);
        snprintf(r->status, sizeof(r->status), "%s", request->status);
        snprintf(r->reason, sizeof(r->reason), "%s", request->reason);
        r->created = request->created;
        r->updated = request->updated;
        ++state->added;
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_set_status(void* user, lantern_str id, lantern_str status, lantern_str reason,
    int64_t updated, bool* found, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    *found = false;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_request* r = &state->kept[i];
        if (!r->used || !same(r->id, id))
            continue;
        snprintf(r->status, sizeof(r->status), "%.*s", (int)status.size, status.data);
        snprintf(r->reason, sizeof(r->reason), "%.*s", (int)reason.size, reason.size == 0 ? "" : reason.data);
        r->updated = updated;
        *found     = true;
        ++state->decided;
    }
    return LANTERN_OK;
}

static lantern_status cb_remove(
    void* user, lantern_str account, lantern_str id, lantern_request_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        kept_request* r = &state->kept[i];
        if (!r->used || !same(r->user, account) || !same(r->id, id))
            continue;
        const lantern_status status = put(sink, r);
        r->used                     = false;
        ++state->removed;
        return status;
    }
    return LANTERN_OK;
}

static lantern_status cb_forget(void* user, lantern_str account, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->kept[i].used && same(state->kept[i].user, account))
            state->kept[i].used = false;
    ++state->forgotten;
    return LANTERN_OK;
}

static void cb_release(void* user)
{
    ++((store_state*)user)->released;
}

/* Never the same bytes twice: two requests must not share an id */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    static uint32_t drawn;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(0x30 + (drawn++ * 7 + i * 13) % 90);
    return LANTERN_OK;
}

static int64_t fixed_time(void* user)
{
    (void)user;
    return 1790000000;
}

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    store_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_request_store* requests;
    lantern_server* server;
} rig;

typedef enum store_kind
{
    STORE_NONE,
    STORE_CALLBACKS,
    STORE_MEMORY
} store_kind;

/* mira holds the scopes requests and admin, noor requests alone, ines the library alone. */
static bool rig_open(rig* r, store_kind kind)
{
    memset(r, 0, sizeof(*r));
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    static const char* const origins[]        = { "https://app.example.org" };
    static const char* const mira_scopes[]    = { "library", "requests", "admin" };
    static const char* const noor_scopes[]    = { "library", "requests" };
    static const char* const ines_scopes[]    = { "library" };
    lantern_account_info mira                 = LANTERN_INIT(lantern_account_info);
    mira.name                                 = "mira";
    mira.scopes                               = mira_scopes;
    mira.scope_count                          = 3;
    lantern_account_info noor                 = LANTERN_INIT(lantern_account_info);
    noor.name                                 = "noor";
    noor.scopes                               = noor_scopes;
    noor.scope_count                          = 2;
    lantern_account_info ines                 = LANTERN_INIT(lantern_account_info);
    ines.name                                 = "ines";
    ines.scopes                               = ines_scopes;
    ines.scope_count                          = 1;
    const lantern_str device                  = { "Phone", 5 };
    const lantern_str mira_token              = { MIRA, strlen(MIRA) };
    const lantern_str noor_token              = { NOOR, strlen(NOOR) };
    const lantern_str mira_name               = { "mira", 4 };
    const lantern_str noor_name               = { "noor", 4 };
    lantern_server_options options            = LANTERN_INIT(lantern_server_options);
    options.uid                               = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                              = "Frostline shelf";
    options.base                              = BASE;
    options.cors_origins                      = origins;
    options.cors_origin_count                 = 1;
    lantern_request_callbacks store           = LANTERN_INIT(lantern_request_callbacks);
    store.user                                = &r->state;
    store.requests                            = cb_requests;
    store.request                             = cb_request;
    store.add                                 = cb_add;
    store.set_status                          = cb_set_status;
    store.remove                              = cb_remove;
    store.forget                              = cb_forget;
    store.release                             = cb_release;
    bool built = CHECK_CALL(lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error),
                     LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &mira, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &noor, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &ines, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, mira_token, mira_name, device, mira_scopes,
                          3, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, noor_token, noor_name, device, noor_scopes,
                          2, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error);
    if (!built)
        return false;
    if (kind == STORE_CALLBACKS)
        built = CHECK_CALL(
            lantern_request_store_create(&store, &r->allocator, &r->requests, &error), LANTERN_OK, &error);
    else if (kind == STORE_MEMORY)
        built = CHECK_CALL(
            lantern_request_store_create_memory(&r->allocator, &r->requests, &error), LANTERN_OK, &error);
    options.accounts = r->accounts;
    options.requests = r->requests;
    return built
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_request_store_free(r->requests);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

static lantern_status ask(const rig* r, const char* method, const char* target, const char* token,
    const char* body, lantern_server_response** out)
{
    lantern_header headers[3];
    size_t count = 0;
    char bearer[160];
    if (token != NULL)
    {
        snprintf(bearer, sizeof(bearer), "Bearer %s", token);
        headers[count].name.data  = "Authorization";
        headers[count].name.size  = strlen("Authorization");
        headers[count].value.data = bearer;
        headers[count].value.size = strlen(bearer);
        ++count;
    }
    headers[count].name.data  = "Host";
    headers[count].name.size  = strlen("Host");
    headers[count].value.data = "shelf.example.org";
    headers[count].value.size = strlen("shelf.example.org");
    ++count;
    if (body != NULL)
    {
        headers[count].name.data  = "Content-Type";
        headers[count].name.size  = strlen("Content-Type");
        headers[count].value.data = "application/json";
        headers[count].value.size = strlen("application/json");
        ++count;
    }
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method.data            = method;
    request.method.size            = strlen(method);
    request.target.data            = target;
    request.target.size            = strlen(target);
    request.headers                = headers;
    request.header_count           = count;
    request.body                   = (const uint8_t*)body;
    request.body_size              = body != NULL ? strlen(body) : 0;
    request.scheme.data            = "https";
    request.scheme.size            = 5;
    request.remote.data            = "127.0.0.1";
    request.remote.size            = 9;
    lantern_error error            = LANTERN_INIT(lantern_error);
    return lantern_server_handle(r->server, &request, out, &error);
}

static bool body_has(const lantern_server_response* response, const char* part)
{
    const lantern_str body = lantern_server_response_body(response);
    return body.data != NULL && strstr(body.data, part) != NULL;
}

/* The status of a request, its answer freed */
static int status_of(
    const rig* r, const char* method, const char* target, const char* token, const char* body)
{
    lantern_server_response* response = NULL;
    if (ask(r, method, target, token, body, &response) != LANTERN_OK)
        return -1;
    const int status = lantern_server_response_status(response);
    lantern_server_response_free(response);
    return status;
}

#define ASK_BODY(title) "{\"schema\":1,\"platform\":\"switch\",\"title_id\":\"" title "\"}"
#define LAMP "0100AB1200010000"
#define MOON "0100CD3400020000"

/* The id of the first request a listing shows, copied from its body. */
static bool first_id(const lantern_server_response* response, char* out, size_t size)
{
    const lantern_str body = lantern_server_response_body(response);
    const char* at         = body.data == NULL ? NULL : strstr(body.data, "\"id\":\"");
    if (at == NULL)
        return false;
    at += strlen("\"id\":\"");
    const char* end = strchr(at, '"');
    if (end == NULL || (size_t)(end - at) >= size)
        return false;
    memcpy(out, at, (size_t)(end - at));
    out[end - at] = '\0';
    return true;
}

static void exercise_a_store(rig* r)
{
    lantern_server_response* response = NULL;
    /* Nothing asked yet */
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/requests?platform=switch", NOOR, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"requests\":[]"));
    lantern_server_response_free(response);
    /* Asking makes an open request; asking again for the title gives it back */
    REQUIRE_STATUS(ask(r, "POST", BASE "/v1/requests", NOOR, ASK_BODY(LAMP), &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"status\":\"open\""));
    lantern_server_response_free(response);
    CHECK(status_of(r, "POST", BASE "/v1/requests", NOOR, ASK_BODY(LAMP)) == 200);
    CHECK(status_of(r, "POST", BASE "/v1/requests", NOOR, ASK_BODY(MOON)) == 201);
    /* An account without the scope has no requests */
    CHECK(status_of(r, "GET", BASE "/v1/requests?platform=switch", NULL, NULL) != 200);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/requests?platform=switch", NOOR, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, LAMP));
    CHECK(body_has(response, MOON));
    char id[64];
    CHECK(first_id(response, id, sizeof(id)));
    lantern_server_response_free(response);
    /* An administrator lists everyone's, with their account, and decides */
    CHECK(status_of(r, "GET", BASE "/v1/admin/requests", NOOR, NULL) == 403);
    REQUIRE_STATUS(
        ask(r, "GET", BASE "/v1/admin/requests?status=open&user=noor", MIRA, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"user\":\"noor\""));
    lantern_server_response_free(response);
    char target[160];
    snprintf(target, sizeof(target), BASE "/v1/admin/requests/%s", id);
    CHECK(
        status_of(r, "POST", target, MIRA, "{\"schema\":1,\"decision\":\"done\",\"reason\":\"no\"}") == 400);
    REQUIRE_STATUS(
        ask(r, "POST", target, MIRA,
            "{\"schema\":1,\"decision\":\"decline\",\"reason\":\"Only what this household owns.\"}",
            &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"status\":\"declined\""));
    CHECK(body_has(response, "Only what this household owns."));
    lantern_server_response_free(response);
    /* Final: deciding again is a conflict; the requester reads the reason */
    CHECK(status_of(r, "POST", target, MIRA, "{\"schema\":1,\"decision\":\"done\"}") == 409);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/requests?platform=switch", NOOR, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "Only what this household owns."));
    lantern_server_response_free(response);
    /* Withdrawing: the account's own, whatever its status; another's is a 404 */
    snprintf(target, sizeof(target), BASE "/v1/requests/%s", id);
    CHECK(status_of(r, "DELETE", target, MIRA, NULL) == 404);
    CHECK(status_of(r, "DELETE", target, NOOR, NULL) == 204);
    CHECK(status_of(r, "DELETE", target, NOOR, NULL) == 404);
}

static void the_apps_callbacks_keep_the_requests(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS));
    exercise_a_store(&r);
    CHECK(r.state.added == 2);
    CHECK(r.state.decided == 1);
    CHECK(r.state.removed == 1);
    /* Deleting an account erases its requests (§ 5.7) */
    CHECK(status_of(&r, "DELETE", BASE "/v1/admin/users/noor?confirm=noor", MIRA, NULL) == 204);
    CHECK(r.state.forgotten == 1);
    int left = 0;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        left += r.state.kept[i].used ? 1 : 0;
    CHECK(left == 0);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void the_librarys_own_store_keeps_them_in_memory(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY));
    exercise_a_store(&r);
    rig_close(&r);
}

static void a_server_without_a_store_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_NONE));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"requests\":0"));
    lantern_server_response_free(response);
    CHECK(status_of(&r, "GET", BASE "/v1/requests?platform=switch", MIRA, NULL) == 404);
    CHECK(status_of(&r, "GET", BASE "/v1/admin/requests", MIRA, NULL) == 404);
    lantern_error error = LANTERN_INIT(lantern_error);
    size_t settled      = 7;
    CHECK_STATUS(lantern_server_settle_requests(r.server, &settled, &error), LANTERN_ERROR_USAGE);
    CHECK(settled == 0);
    rig_close(&r);
}

static void a_server_settles_requests_whose_title_arrived(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY));
    lantern_error error = LANTERN_INIT(lantern_error);
    size_t settled      = 7;
    CHECK_CALL(lantern_server_settle_requests(r.server, &settled, &error), LANTERN_OK, &error);
    CHECK(settled == 0);
    CHECK_CALL(lantern_server_settle_requests(r.server, NULL, &error), LANTERN_OK, &error);
    CHECK_STATUS(lantern_server_settle_requests(NULL, &settled, &error), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

static void requests_need_accounts(void)
{
    counting_allocator counter   = { 0, 0, 0 };
    lantern_allocator allocator  = counting_allocator_make(&counter);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_request_store* store = NULL;
    REQUIRE_CALL(lantern_request_store_create_memory(&allocator, &store, &error), LANTERN_OK, &error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    lantern_random* random                    = NULL;
    lantern_clock* clock                      = NULL;
    lantern_library* library                  = NULL;
    lantern_server* server                    = NULL;
    REQUIRE_CALL(lantern_random_create(&random_callbacks, &allocator, &random, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_clock_create(&clock_callbacks, &allocator, &clock, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_library_create(&callbacks, &allocator, &library, &error), LANTERN_OK, &error);
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.requests               = store;
    CHECK_STATUS(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    lantern_request_store_free(store);
    lantern_request_store_free(NULL);
    CHECK(counter.live == 0);
}

static void a_store_of_callbacks_must_be_complete(void)
{
    counting_allocator counter      = { 0, 0, 0 };
    lantern_allocator allocator     = counting_allocator_make(&counter);
    lantern_error error             = LANTERN_INIT(lantern_error);
    lantern_request_store* store    = (lantern_request_store*)&counter;
    lantern_request_callbacks given = LANTERN_INIT(lantern_request_callbacks);
    given.requests                  = cb_requests;
    CHECK_STATUS(lantern_request_store_create(&given, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    CHECK_STATUS(lantern_request_store_create(NULL, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_request_store_create_memory(&allocator, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_request_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK(counter.live == 0);
}

static void a_failing_callback_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS));
    r.state.failing = LANTERN_ERROR_LIMIT;
    CHECK(status_of(&r, "GET", BASE "/v1/requests?platform=switch", NOOR, NULL) == 500);
    CHECK(status_of(&r, "POST", BASE "/v1/requests", NOOR, ASK_BODY(LAMP)) == 500);
    CHECK(status_of(&r, "GET", BASE "/v1/admin/requests", MIRA, NULL) == 500);
    r.state.failing = LANTERN_OK;
    CHECK(status_of(&r, "GET", BASE "/v1/requests?platform=switch", NOOR, NULL) == 200);
    rig_close(&r);
}

const test_case requests_server_tests[] = {
    { "requests: the app's callbacks keep them", the_apps_callbacks_keep_the_requests },
    { "requests: the library's own store keeps them in memory", the_librarys_own_store_keeps_them_in_memory },
    { "requests: a server without a store offers none", a_server_without_a_store_offers_none },
    { "requests: settled when their title arrived", a_server_settles_requests_whose_title_arrived },
    { "requests: need accounts", requests_need_accounts },
    { "requests: a store of callbacks must be complete", a_store_of_callbacks_must_be_complete },
    { "requests: a failing callback is a 500", a_failing_callback_is_a_500 },
};
const size_t requests_server_test_count = sizeof(requests_server_tests) / sizeof(requests_server_tests[0]);
