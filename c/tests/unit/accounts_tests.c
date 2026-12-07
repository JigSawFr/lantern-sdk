/* The server's accounts through the C API (lantern_account_store_*): the
 * library's store in memory and the app's callbacks, the tokens and the
 * pairing they allow, the approval page's side of a pairing, what a misuse
 * says, and that nothing leaks or is released twice. No socket: each request
 * is handed to lantern_server_handle(). Every name here is made up (Kim,
 * Noor, Mira, Frostline Tales). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define NOOR_TOKEN "et_noor-0123456789abcdef0123456789abcdef"
#define BOUND_TOKEN "et_bound-0123456789abcdef0123456789abcdef"

static lantern_status library_platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status library_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)user;
    (void)filter;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status library_file(
    void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)name;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(i * 37U + 11U);
    return LANTERN_OK;
}

/* The clock the tests move */
static int64_t test_now = 1790000000;

static int64_t fixed_time(void* user)
{
    (void)user;
    return test_now;
}

/* ------------------------------------------------------ The app's own store */

#define KIM_TOKEN "et_kim-0123456789abcdef0123456789abcdef"

typedef struct store_state
{
    int account_calls;
    int device_of_calls;
    int add_pairing_calls;
    int poll_calls;
    int released;
    uint8_t kim_hash[32]; /* the token of Kim's tablet */
    lantern_status failing; /* what account() answers when it is not OK */
    bool unterminated; /* account() fails with a detail that fills the field, no NUL (a hostile callback) */
    bool add_twice; /* account() adds Kim twice: the second add is refused */
    lantern_status second_add;
    lantern_pairing_poll_kind poll_kind;
    char device[64]; /* the device name of the last pairing kept */
    char poll[64]; /* its poll address, as the server wrote it */
    size_t scope_count;
    bool has_key;
} store_state;

static lantern_status store_account(
    void* user, lantern_str name, lantern_account_sink* sink, lantern_error* error)
{
    store_state* state = user;
    ++state->account_calls;
    if (state->failing != LANTERN_OK)
    {
        if (state->unterminated && error != NULL && error->struct_size != 0)
        {
            error->status = state->failing;
            memset(error->detail, 'x', sizeof error->detail);
        }
        else
            lantern_error_set(error, state->failing, "the database is down");
        return state->failing;
    }
    if (!STR_EQ(name, "kim"))
        return LANTERN_OK;
    static const char* const scopes[] = { "library" };
    lantern_account_info kim          = LANTERN_INIT(lantern_account_info);
    kim.name                          = "kim";
    kim.scopes                        = scopes;
    kim.scope_count                   = 1;
    kim.created                       = 1789000000;
    lantern_status status             = lantern_account_sink_add(sink, &kim);
    if (state->add_twice)
        state->second_add = lantern_account_sink_add(sink, &kim);
    return status;
}

static lantern_status store_device_of(
    void* user, const uint8_t token_sha256[32], int64_t now, lantern_device_sink* sink, lantern_error* error)
{
    (void)now;
    (void)error;
    store_state* state = user;
    ++state->device_of_calls;
    if (memcmp(token_sha256, state->kim_hash, 32) != 0)
        return LANTERN_OK;
    static const char* const scopes[] = { "library" };
    lantern_device_info device        = LANTERN_INIT(lantern_device_info);
    device.id                         = "d_0123456789abcdef";
    device.user                       = "kim";
    device.name                       = "Kim's tablet";
    device.scopes                     = scopes;
    device.scope_count                = 1;
    device.created                    = 1789000000;
    return lantern_device_sink_add(sink, &device);
}

static lantern_status store_add_device(
    void* user, const lantern_device_info* device, const uint8_t token_sha256[32], lantern_error* error)
{
    (void)user;
    (void)device;
    (void)token_sha256;
    (void)error;
    return LANTERN_OK;
}

static lantern_status store_devices(
    void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error)
{
    (void)user;
    (void)account;
    (void)now;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status store_revoke_device(void* user, lantern_str id, bool* found, lantern_error* error)
{
    (void)user;
    (void)id;
    (void)error;
    *found = false;
    return LANTERN_OK;
}

static void copy_into(char* out, size_t room, const char* text)
{
    snprintf(out, room, "%s", text);
}

static lantern_status store_add_pairing(void* user, const lantern_pairing_info* pairing, int64_t now,
    lantern_pairing_added* result, lantern_error* error)
{
    (void)now;
    (void)error;
    store_state* state = user;
    ++state->add_pairing_calls;
    copy_into(state->device, sizeof(state->device), pairing->device);
    copy_into(state->poll, sizeof(state->poll), pairing->poll);
    state->scope_count = pairing->scope_count;
    state->has_key     = pairing->has_key;
    *result            = LANTERN_PAIRING_ADDED;
    return LANTERN_OK;
}

static lantern_status store_pairing(
    void* user, lantern_str key, int64_t now, lantern_pairing_sink* sink, lantern_error* error)
{
    (void)user;
    (void)key;
    (void)now;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static lantern_status store_approve_pairing(void* user, lantern_str poll, lantern_str account,
    const char* const* granted, size_t granted_count, lantern_str token, bool has_token_lifetime,
    int64_t token_lifetime, int64_t now, bool* done, lantern_error* error)
{
    (void)user;
    (void)poll;
    (void)account;
    (void)granted;
    (void)granted_count;
    (void)token;
    (void)has_token_lifetime;
    (void)token_lifetime;
    (void)now;
    (void)error;
    *done = true;
    return LANTERN_OK;
}

static lantern_status store_refuse_pairing(
    void* user, lantern_str poll, int64_t now, bool* done, lantern_error* error)
{
    (void)user;
    (void)poll;
    (void)now;
    (void)error;
    *done = true;
    return LANTERN_OK;
}

static lantern_status store_poll_pairing(
    void* user, lantern_str poll, int64_t now, lantern_pairing_poll_sink* sink, lantern_error* error)
{
    (void)poll;
    (void)now;
    (void)error;
    store_state* state = user;
    ++state->poll_calls;
    if (state->poll_kind == LANTERN_PAIRING_POLL_UNKNOWN)
        return LANTERN_OK; /* says nothing: the pairing is gone */
    static const char* const scopes[] = { "library" };
    lantern_pairing_poll_info found   = LANTERN_INIT(lantern_pairing_poll_info);
    found.kind                        = state->poll_kind;
    found.retry_after                 = 3;
    found.token                       = "et_from-the-store-0123456789abcdef0123";
    found.scopes                      = scopes;
    found.scope_count                 = 1;
    return lantern_pairing_poll_sink_set(sink, &found);
}

static lantern_status store_forget_user(void* user, lantern_str account, lantern_error* error)
{
    (void)user;
    (void)account;
    (void)error;
    return LANTERN_OK;
}

static void store_release(void* user)
{
    ++((store_state*)user)->released;
}

static lantern_account_callbacks store_callbacks(store_state* state)
{
    lantern_account_callbacks callbacks = LANTERN_INIT(lantern_account_callbacks);
    callbacks.user                      = state;
    callbacks.account                   = store_account;
    callbacks.device_of                 = store_device_of;
    callbacks.add_device                = store_add_device;
    callbacks.devices                   = store_devices;
    callbacks.revoke_device             = store_revoke_device;
    callbacks.add_pairing               = store_add_pairing;
    callbacks.pairing                   = store_pairing;
    callbacks.pairing_by_code           = store_pairing;
    callbacks.approve_pairing           = store_approve_pairing;
    callbacks.refuse_pairing            = store_refuse_pairing;
    callbacks.poll_pairing              = store_poll_pairing;
    callbacks.forget_user               = store_forget_user;
    callbacks.release                   = store_release;
    return callbacks;
}

/* ------------------------------------------------------------------ The rig */

typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    store_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_server* server;
} rig;

/* How a rig's server is made: the store (memory: the library's own), and the options that change */
typedef struct rig_kind
{
    bool memory;
    bool require_auth;
    bool bound_only;
} rig_kind;

static bool rig_open(rig* r, rig_kind kind)
{
    memset(r, 0, sizeof(*r));
    r->allocator = counting_allocator_make(&r->counter);
    lantern_sha256((const uint8_t*)KIM_TOKEN, strlen(KIM_TOKEN), r->state.kim_hash);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                       = library_platforms;
    callbacks.apps                            = library_apps;
    callbacks.file                            = library_file;
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error))
        return false;
    if (kind.memory)
    {
        if (!CHECK_CALL(
                lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error))
            return false;
    }
    else
    {
        const lantern_account_callbacks store = store_callbacks(&r->state);
        if (!CHECK_CALL(lantern_account_store_create(&store, &r->allocator, &r->accounts, &error), LANTERN_OK,
                &error))
            return false;
    }
    static const char* const origins[] = { "https://app.example.org" };
    lantern_server_options options     = LANTERN_INIT(lantern_server_options);
    options.uid                        = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                       = "Frostline shelf";
    options.base                       = BASE;
    options.cors_origins               = origins;
    options.cors_origin_count          = 1;
    options.accounts                   = r->accounts;
    options.require_auth               = kind.require_auth;
    options.bound_only                 = kind.bound_only;
    return CHECK_CALL(
        lantern_server_create(&options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
        LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* One request with an optional token and body; its answer in `*out` */
static lantern_status ask(const rig* r, const char* method, const char* target, const char* token,
    const char* body, lantern_server_response** out)
{
    lantern_header headers[4];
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
    return strstr(lantern_server_response_body(response).data, part) != NULL;
}

/* The status of a request, 0 when it could not be made */
static unsigned status_of(
    const rig* r, const char* method, const char* target, const char* token, const char* body)
{
    lantern_server_response* response = NULL;
    if (ask(r, method, target, token, body, &response) != LANTERN_OK)
        return 0;
    const unsigned status = lantern_server_response_status(response);
    lantern_server_response_free(response);
    return status;
}

/* The text after `key` in a body, up to the next '"' */
static bool member_of(const lantern_server_response* response, const char* key, char* out, size_t room)
{
    const char* at = strstr(lantern_server_response_body(response).data, key);
    if (at == NULL)
        return false;
    at += strlen(key);
    const char* end = strchr(at, '"');
    if (end == NULL || (size_t)(end - at) >= room)
        return false;
    memcpy(out, at, (size_t)(end - at));
    out[end - at] = '\0';
    return true;
}

#define NEW_PAIRING "{\"schema\":1,\"device\":\"Test console\",\"scopes\":[\"library\"]}"

/* ---------------------------------------------------------- The memory store */

static void a_memory_store_takes_accounts(void)
{
    counting_allocator counter   = { 0, 0, 0 };
    lantern_allocator allocator  = counting_allocator_make(&counter);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_account_store* store = NULL;
    REQUIRE_CALL(lantern_account_store_create_memory(&allocator, &store, &error), LANTERN_OK, &error);
    static const char* const scopes[] = { "library", "saves" };
    lantern_account_info mira         = LANTERN_INIT(lantern_account_info);
    mira.name                         = "mira";
    mira.scopes                       = scopes;
    mira.scope_count                  = 2;
    CHECK_CALL(lantern_account_store_add_account(store, &mira, &error), LANTERN_OK, &error);
    /* The same name twice, a name that is not § 5.7's, a scope that is not § 4.2's */
    CHECK_STATUS(lantern_account_store_add_account(store, &mira, &error), LANTERN_ERROR_USAGE);
    lantern_account_info bad = mira;
    bad.name                 = "not a name";
    CHECK_STATUS(lantern_account_store_add_account(store, &bad, &error), LANTERN_ERROR_USAGE);
    static const char* const unknown[] = { "library", "everything" };
    bad                                = mira;
    bad.name                           = "ines";
    bad.scopes                         = unknown;
    CHECK_STATUS(lantern_account_store_add_account(store, &bad, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_account_store_add_account(NULL, &mira, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_account_store_add_account(store, NULL, &error), LANTERN_ERROR_USAGE);

    const lantern_str token = { "et_mira", 7 };
    const lantern_str owner = { "mira", 4 };
    const lantern_str named = { "Mira's phone", 12 };
    CHECK_CALL(lantern_account_store_add_token(
                   store, token, owner, named, scopes, 2, NULL, 1789000000, NULL, &error),
        LANTERN_OK, &error);
    CHECK_STATUS(lantern_account_store_add_token(NULL, token, owner, named, scopes, 2, NULL, 0, NULL, &error),
        LANTERN_ERROR_USAGE);
    lantern_account_store_free(store);
    lantern_account_store_free(NULL);
    CHECK(counter.live == 0);

    /* The store of an app's callbacks takes neither */
    store_state state;
    memset(&state, 0, sizeof(state));
    const lantern_account_callbacks callbacks = store_callbacks(&state);
    REQUIRE_CALL(lantern_account_store_create(&callbacks, &allocator, &store, &error), LANTERN_OK, &error);
    CHECK_STATUS(lantern_account_store_add_account(store, &mira, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_account_store_add_token(store, token, owner, named, scopes, 2, NULL, 0, NULL, &error),
        LANTERN_ERROR_USAGE);
    lantern_account_store_free(store);
    CHECK(state.released == 1);
    CHECK(counter.live == 0);
}

static void a_server_with_accounts_offers_pairing_and_signatures(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true }));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1", NULL, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"pairing\":1"));
    CHECK(body_has(response, "\"signatures\":1"));
    CHECK(body_has(response, "\"state\":\"anonymous\""));
    lantern_server_response_free(response);
    /* An unknown token is a 401 that says how to sign in */
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps", "nobody", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 401);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void tokens_are_the_accounts_to_read(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true }));
    lantern_error error                = LANTERN_INIT(lantern_error);
    static const char* const library[] = { "library" };
    lantern_account_info noor          = LANTERN_INIT(lantern_account_info);
    noor.name                          = "noor";
    noor.scopes                        = library;
    noor.scope_count                   = 1;
    REQUIRE_CALL(lantern_account_store_add_account(r.accounts, &noor, &error), LANTERN_OK, &error);
    const lantern_str token = { NOOR_TOKEN, sizeof(NOOR_TOKEN) - 1 };
    const lantern_str owner = { "noor", 4 };
    const lantern_str named = { "Noor's tablet", 13 };
    REQUIRE_CALL(lantern_account_store_add_token(
                     r.accounts, token, owner, named, library, 1, NULL, 1789000000, NULL, &error),
        LANTERN_OK, &error);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1", NOOR_TOKEN, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"name\":\"noor\""));
    CHECK(body_has(response, "\"state\":\"active\""));
    lantern_server_response_free(response);
    CHECK(status_of(&r, "GET", BASE "/v1/apps", NOOR_TOKEN, NULL) == 200);
    CHECK(status_of(&r, "GET", BASE "/v1/apps", "et_noor-wrong", NULL) == 401);
    rig_close(&r);
}

static void a_bound_token_needs_its_signature(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true }));
    lantern_error error                = LANTERN_INIT(lantern_error);
    static const char* const library[] = { "library" };
    lantern_account_info noor          = LANTERN_INIT(lantern_account_info);
    noor.name                          = "noor";
    noor.scopes                        = library;
    noor.scope_count                   = 1;
    REQUIRE_CALL(lantern_account_store_add_account(r.accounts, &noor, &error), LANTERN_OK, &error);
    uint8_t seed[32];
    lantern_sha256((const uint8_t*)"Noor's fictional key", 20, seed);
    lantern_device_key* key = NULL;
    REQUIRE_CALL(lantern_device_key_from_seed(seed, &r.allocator, &key, &error), LANTERN_OK, &error);
    uint8_t public_key[32];
    lantern_device_key_public_key(key, public_key);
    lantern_device_key_free(key);
    const lantern_str token = { BOUND_TOKEN, sizeof(BOUND_TOKEN) - 1 };
    const lantern_str owner = { "noor", 4 };
    const lantern_str named = { "Noor's console", 14 };
    REQUIRE_CALL(lantern_account_store_add_token(
                     r.accounts, token, owner, named, library, 1, public_key, 1789000000, NULL, &error),
        LANTERN_OK, &error);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps", BOUND_TOKEN, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 401);
    CHECK(body_has(response, "signature_required"));
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_private_server_asks_for_a_token(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true, .require_auth = true }));
    lantern_error error                = LANTERN_INIT(lantern_error);
    static const char* const library[] = { "library" };
    lantern_account_info noor          = LANTERN_INIT(lantern_account_info);
    noor.name                          = "noor";
    noor.scopes                        = library;
    noor.scope_count                   = 1;
    REQUIRE_CALL(lantern_account_store_add_account(r.accounts, &noor, &error), LANTERN_OK, &error);
    const lantern_str token = { NOOR_TOKEN, sizeof(NOOR_TOKEN) - 1 };
    const lantern_str owner = { "noor", 4 };
    const lantern_str named = { "Noor's tablet", 13 };
    REQUIRE_CALL(lantern_account_store_add_token(
                     r.accounts, token, owner, named, library, 1, NULL, 1789000000, NULL, &error),
        LANTERN_OK, &error);
    CHECK(status_of(&r, "GET", BASE "/v1/apps", NULL, NULL) == 401);
    CHECK(status_of(&r, "GET", BASE "/v1/apps", NOOR_TOKEN, NULL) == 200);
    /* The handshake and the pairing stay open to every caller (§ 4.2) */
    CHECK(status_of(&r, "GET", BASE "/v1", NULL, NULL) == 200);
    CHECK(status_of(&r, "POST", BASE "/v1/pairing", NULL, NEW_PAIRING) == 200);
    rig_close(&r);
}

static void a_pairing_is_approved_by_the_app(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true }));
    lantern_error error                = LANTERN_INIT(lantern_error);
    static const char* const library[] = { "library" };
    lantern_account_info noor          = LANTERN_INIT(lantern_account_info);
    noor.name                          = "noor";
    noor.scopes                        = library;
    noor.scope_count                   = 1;
    REQUIRE_CALL(lantern_account_store_add_account(r.accounts, &noor, &error), LANTERN_OK, &error);

    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "POST", BASE "/v1/pairing", NULL, NEW_PAIRING, &response), LANTERN_OK);
    REQUIRE(lantern_server_response_status(response) == 200);
    char code[16], poll[96];
    REQUIRE(member_of(response, "\"code\":\"", code, sizeof(code)));
    REQUIRE(member_of(response, "\"poll\":\"", poll, sizeof(poll)));
    lantern_server_response_free(response);
    CHECK(strlen(code) == 9);
    CHECK(status_of(&r, "GET", poll, NULL, NULL) == 202);

    /* The approval page looks the code up as the user typed it */
    char typed[16];
    snprintf(typed, sizeof(typed), "%.4s %.4s", code, code + 5);
    for (char* c = typed; *c != '\0'; ++c)
        if (*c >= 'A' && *c <= 'Z')
            *c = (char)(*c - 'A' + 'a');
    lantern_waiting_pairing* waiting = NULL;
    const lantern_str given          = { typed, strlen(typed) };
    REQUIRE_CALL(lantern_server_waiting_pairing(r.server, given, &waiting, &error), LANTERN_OK, &error);
    CHECK(STR_EQ(lantern_waiting_pairing_get_code(waiting), code));
    CHECK(STR_EQ(lantern_waiting_pairing_get_device(waiting), "Test console"));
    CHECK(lantern_waiting_pairing_get_scope_count(waiting) == 1);
    CHECK(STR_EQ(lantern_waiting_pairing_get_scope_at(waiting, 0), "library"));
    CHECK(lantern_waiting_pairing_get_scope_at(waiting, 1).size == 0);
    CHECK(!lantern_waiting_pairing_get_bound(waiting));
    lantern_waiting_pairing_free(waiting);
    lantern_waiting_pairing_free(NULL);
    const lantern_str nothing = { "ZZZZ-ZZZZ", 9 };
    CHECK_STATUS(lantern_server_waiting_pairing(r.server, nothing, &waiting, &error), LANTERN_ABSENT);
    CHECK(waiting == NULL);

    /* An account that does not exist cannot approve; nothing waiting under another code */
    const lantern_str ghost  = { "ghost", 5 };
    const lantern_str owner  = { "noor", 4 };
    lantern_strings* granted = NULL;
    CHECK_STATUS(
        lantern_server_approve_pairing(r.server, given, ghost, NULL, 0, &r.allocator, &granted, &error),
        LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_server_approve_pairing(r.server, nothing, owner, NULL, 0, &r.allocator, &granted, &error),
        LANTERN_ABSENT);
    REQUIRE_CALL(
        lantern_server_approve_pairing(r.server, given, owner, NULL, 0, &r.allocator, &granted, &error),
        LANTERN_OK, &error);
    CHECK(lantern_strings_count(granted) == 1);
    CHECK(STR_EQ(lantern_strings_at(granted, 0), "library"));
    lantern_strings_free(granted);

    /* The token waits for the device's next poll, once, after the interval it was told */
    test_now += 10;
    REQUIRE_STATUS(ask(&r, "GET", poll, NULL, NULL, &response), LANTERN_OK);
    REQUIRE(lantern_server_response_status(response) == 200);
    char token[96];
    REQUIRE(member_of(response, "\"token\":\"", token, sizeof(token)));
    lantern_server_response_free(response);
    CHECK(status_of(&r, "GET", poll, NULL, NULL) == 410);
    CHECK(status_of(&r, "GET", BASE "/v1/apps", token, NULL) == 200);
    test_now = 1790000000;
    rig_close(&r);
}

static void a_pairing_is_refused_by_the_app(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = true }));
    lantern_error error               = LANTERN_INIT(lantern_error);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "POST", BASE "/v1/pairing", NULL, NEW_PAIRING, &response), LANTERN_OK);
    REQUIRE(lantern_server_response_status(response) == 200);
    char code[16], poll[96];
    REQUIRE(member_of(response, "\"code\":\"", code, sizeof(code)));
    REQUIRE(member_of(response, "\"poll\":\"", poll, sizeof(poll)));
    lantern_server_response_free(response);
    const lantern_str given = { code, strlen(code) };
    CHECK_CALL(lantern_server_refuse_pairing(r.server, given, &error), LANTERN_OK, &error);
    CHECK_STATUS(lantern_server_refuse_pairing(r.server, given, &error), LANTERN_ABSENT);
    CHECK(status_of(&r, "GET", poll, NULL, NULL) == 410);
    CHECK_STATUS(lantern_server_refuse_pairing(NULL, given, &error), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

/* ----------------------------------------------------------- The app's store */

static void the_app_s_store_knows_the_tokens(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = false }));
    CHECK(status_of(&r, "GET", BASE "/v1/apps", KIM_TOKEN, NULL) == 200);
    CHECK(r.state.device_of_calls == 1);
    CHECK(r.state.account_calls >= 1);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1", KIM_TOKEN, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"name\":\"kim\""));
    lantern_server_response_free(response);
    /* Another token is nobody's */
    CHECK(status_of(&r, "GET", BASE "/v1/apps", "et_other", NULL) == 401);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void the_app_s_store_keeps_the_pairings(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = false }));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(
        ask(&r, "POST", BASE "/v1/pairing", NULL,
            "{\"schema\":1,\"device\":\"Kim's phone\",\"scopes\":[\"library\",\"saves\"]}", &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    lantern_server_response_free(response);
    CHECK(r.state.add_pairing_calls == 1);
    CHECK(strcmp(r.state.device, "Kim's phone") == 0);
    CHECK(r.state.scope_count == 2);
    CHECK(!r.state.has_key);
    CHECK(strncmp(r.state.poll, "p_", 2) == 0);

    /* What its poll says is the answer: approved with a token, too soon, unknown */
    char poll[96];
    snprintf(poll, sizeof(poll), BASE "/v1/pairing/%s", r.state.poll);
    r.state.poll_kind = LANTERN_PAIRING_POLL_APPROVED;
    REQUIRE_STATUS(ask(&r, "GET", poll, NULL, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "et_from-the-store-0123456789abcdef0123"));
    lantern_server_response_free(response);
    r.state.poll_kind = LANTERN_PAIRING_POLL_TOO_SOON;
    REQUIRE_STATUS(ask(&r, "GET", poll, NULL, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 429);
    lantern_server_response_free(response);
    r.state.poll_kind = LANTERN_PAIRING_POLL_PENDING;
    CHECK(status_of(&r, "GET", poll, NULL, NULL) == 202);
    r.state.poll_kind = LANTERN_PAIRING_POLL_UNKNOWN;
    CHECK(status_of(&r, "GET", poll, NULL, NULL) == 410);
    CHECK(r.state.poll_calls == 4);
    rig_close(&r);
}

static void a_failing_store_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = false }));
    r.state.failing = LANTERN_ERROR_STORAGE;
    CHECK(status_of(&r, "GET", BASE "/v1/apps", KIM_TOKEN, NULL) == 500);
    rig_close(&r);
}

static void a_detail_without_its_nul_is_read_no_further(void)
{
    /* Under the sanitizers this reads past the struct if the library trusts the NUL */
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = false }));
    r.state.failing      = LANTERN_ERROR_STORAGE;
    r.state.unterminated = true;
    CHECK(status_of(&r, "GET", BASE "/v1/apps", KIM_TOKEN, NULL) == 500);
    rig_close(&r);
}

static void a_store_that_answers_twice_is_told(void)
{
    rig r;
    REQUIRE(rig_open(&r, (rig_kind) { .memory = false }));
    r.state.add_twice = true;
    CHECK(status_of(&r, "GET", BASE "/v1/apps", KIM_TOKEN, NULL) == 200);
    CHECK(r.state.second_add == LANTERN_ERROR_USAGE);
    rig_close(&r);
}

static lantern_status admin_accounts(void* user, lantern_account_sink* sink, lantern_error* error)
{
    (void)user;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static void what_a_misuse_says(void)
{
    counting_allocator counter   = { 0, 0, 0 };
    lantern_allocator allocator  = counting_allocator_make(&counter);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_account_store* store = NULL;
    store_state state;
    memset(&state, 0, sizeof(state));
    lantern_account_callbacks callbacks = store_callbacks(&state);
    CHECK_STATUS(lantern_account_store_create(NULL, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_account_store_create(&callbacks, &allocator, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_account_store_create_memory(&allocator, NULL, &error), LANTERN_ERROR_USAGE);
    /* A callback the store needs is missing */
    callbacks.poll_pairing = NULL;
    CHECK_STATUS(lantern_account_store_create(&callbacks, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    /* The administration callbacks: all or none */
    callbacks          = store_callbacks(&state);
    callbacks.accounts = admin_accounts;
    CHECK_STATUS(lantern_account_store_create(&callbacks, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    CHECK(counter.live == 0);

    /* The sinks refuse what the server cannot keep */
    CHECK_STATUS(lantern_account_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_device_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_pairing_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_invitation_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_pairing_poll_sink_set(NULL, NULL), LANTERN_ERROR_USAGE);

    /* A server asks for a token only when it can check one */
    lantern_random_callbacks random_callbacks   = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                       = fill_random;
    lantern_clock_callbacks clock_callbacks     = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds                = fixed_time;
    lantern_library_callbacks library_callbacks = LANTERN_INIT(lantern_library_callbacks);
    library_callbacks.platforms                 = library_platforms;
    library_callbacks.apps                      = library_apps;
    library_callbacks.file                      = library_file;
    lantern_random* random                      = NULL;
    lantern_clock* clock                        = NULL;
    lantern_library* library                    = NULL;
    REQUIRE_CALL(lantern_random_create(&random_callbacks, &allocator, &random, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_clock_create(&clock_callbacks, &allocator, &clock, &error), LANTERN_OK, &error);
    REQUIRE_CALL(
        lantern_library_create(&library_callbacks, &allocator, &library, &error), LANTERN_OK, &error);
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.require_auth           = true;
    lantern_server* server         = NULL;
    CHECK_STATUS(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    options.require_auth = false;
    options.bound_only   = true;
    CHECK_STATUS(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    /* Without an account store, there is no approval page's side either */
    options.bound_only = false;
    REQUIRE_CALL(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_OK, &error);
    const lantern_str code           = { "ABCD-EFGH", 9 };
    lantern_waiting_pairing* waiting = NULL;
    CHECK_STATUS(lantern_server_waiting_pairing(server, code, &waiting, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_approve_pairing(server, code, code, NULL, 0, &allocator, NULL, &error),
        LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_server_refuse_pairing(server, code, &error), LANTERN_ERROR_USAGE);
    lantern_server_free(server);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    CHECK(counter.live == 0);
}

const test_case accounts_tests[] = {
    { "accounts: the library's store takes accounts and tokens, the app's does not",
        a_memory_store_takes_accounts },
    { "accounts: a server with a store offers pairing and signatures",
        a_server_with_accounts_offers_pairing_and_signatures },
    { "accounts: a token is its account", tokens_are_the_accounts_to_read },
    { "accounts: a bound token is not taken without its signature", a_bound_token_needs_its_signature },
    { "accounts: a private server asks for a token, not for the handshake",
        a_private_server_asks_for_a_token },
    { "accounts: the app approves a pairing, once", a_pairing_is_approved_by_the_app },
    { "accounts: the app refuses a pairing", a_pairing_is_refused_by_the_app },
    { "accounts: the app's store knows the tokens", the_app_s_store_knows_the_tokens },
    { "accounts: the app's store keeps the pairings and polls them", the_app_s_store_keeps_the_pairings },
    { "accounts: a failing store is a 500", a_failing_store_is_a_500 },
    { "accounts: a detail without its NUL is read no further", a_detail_without_its_nul_is_read_no_further },
    { "accounts: a store that answers twice is told", a_store_that_answers_twice_is_told },
    { "accounts: what a misuse says", what_a_misuse_says },
};
const size_t accounts_test_count = sizeof(accounts_tests) / sizeof(accounts_tests[0]);
