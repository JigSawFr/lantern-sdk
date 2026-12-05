/* The sync data (§ 20) of a server, through the C API (lantern_server_*): the app's callbacks over its own
 * store and the library's, in memory; the overview, a wish written, read back and deleted, a collection
 * erased with a new generation, an account deleted, what is not offered is not, and a failing callback is
 * told. Every name here is made up. */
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
#define LAMP "0100AB1200010000"
#define MOON "0100CD3400020000"
#define WISH_KEY "switch/" LAMP

/* An item as the callbacks' store keeps it */
typedef struct kept_item
{
    bool used;
    char user[24];
    char collection[16];
    char key[48];
    char value[160];
    bool deleted;
    char updated[32];
    uint64_t rev;
} kept_item;

typedef struct store_state
{
    kept_item kept[KEPT_MAX];
    uint64_t revs[2]; /* wishes, installed */
    int generation; /* the number of the account's generation */
    int overviews;
    int reads;
    int writes;
    int erased;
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

static int64_t fixed_time(void* user)
{
    (void)user;
    return 1790000000;
}

static size_t collection_index(lantern_str collection)
{
    return same("installed", collection) ? 1 : 0;
}

static lantern_status fail_if_asked(store_state* state, lantern_error* error)
{
    if (state->failing == LANTERN_OK)
        return LANTERN_OK;
    lantern_error_set(error, state->failing, "the database is down");
    return state->failing;
}

static lantern_status put_generation(store_state* state, lantern_sync_sink* sink)
{
    char generation[24];
    snprintf(generation, sizeof(generation), "g_kept%d", state->generation);
    return lantern_sync_sink_set_generation(sink, (lantern_str) { generation, strlen(generation) });
}

static lantern_status cb_overview(
    void* user, lantern_str account, int64_t now, lantern_sync_sink* sink, lantern_error* error)
{
    store_state* state = user;
    (void)now;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    ++state->overviews;
    if (put_generation(state, sink) != LANTERN_OK)
        return LANTERN_ERROR_USAGE;
    static const char* const names[2] = { "wishes", "installed" };
    for (size_t c = 0; c < 2; ++c)
    {
        uint64_t live = 0;
        for (size_t i = 0; i < KEPT_MAX; ++i)
            if (state->kept[i].used && same(state->kept[i].user, account)
                && strcmp(state->kept[i].collection, names[c]) == 0 && !state->kept[i].deleted)
                ++live;
        if (state->revs[c] != 0
            && lantern_sync_sink_add_collection(
                   sink, (lantern_str) { names[c], strlen(names[c]) }, state->revs[c], live)
                != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_read(void* user, lantern_str account, lantern_str collection, int64_t now,
    lantern_sync_sink* sink, lantern_error* error)
{
    store_state* state = user;
    (void)now;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    ++state->reads;
    if (put_generation(state, sink) != LANTERN_OK
        || lantern_sync_sink_set_rev(sink, state->revs[collection_index(collection)], 0) != LANTERN_OK)
        return LANTERN_ERROR_USAGE;
    for (size_t i = 0; i < KEPT_MAX; ++i)
    {
        const kept_item* k = &state->kept[i];
        if (!k->used || !same(k->user, account) || !same(k->collection, collection))
            continue;
        lantern_stored_sync_item item = LANTERN_INIT(lantern_stored_sync_item);
        item.key                      = k->key;
        item.value                    = k->value;
        item.deleted                  = k->deleted;
        item.updated                  = k->updated;
        item.rev                      = k->rev;
        if (lantern_sync_sink_add_item(sink, &item) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

static lantern_status cb_write(void* user, lantern_str account, lantern_str collection,
    const lantern_stored_sync_item* items, size_t count, uint64_t rev, int64_t now, lantern_error* error)
{
    store_state* state = user;
    (void)now;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t n = 0; n < count; ++n)
    {
        kept_item* at = NULL;
        for (size_t i = 0; i < KEPT_MAX && at == NULL; ++i)
            if (state->kept[i].used && same(state->kept[i].user, account)
                && same(state->kept[i].collection, collection)
                && strcmp(state->kept[i].key, items[n].key) == 0)
                at = &state->kept[i];
        for (size_t i = 0; i < KEPT_MAX && at == NULL; ++i)
            if (!state->kept[i].used)
                at = &state->kept[i];
        if (at == NULL)
            return LANTERN_ERROR_LIMIT;
        at->used = true;
        snprintf(at->user, sizeof(at->user), "%.*s", (int)account.size, account.data);
        snprintf(at->collection, sizeof(at->collection), "%.*s", (int)collection.size, collection.data);
        snprintf(at->key, sizeof(at->key), "%s", items[n].key);
        snprintf(at->value, sizeof(at->value), "%s", items[n].value);
        snprintf(at->updated, sizeof(at->updated), "%s", items[n].updated);
        at->deleted = items[n].deleted;
        at->rev     = items[n].rev;
    }
    state->revs[collection_index(collection)] = rev;
    ++state->writes;
    return LANTERN_OK;
}

static lantern_status cb_erase(
    void* user, lantern_str account, lantern_str collection, lantern_sync_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < KEPT_MAX; ++i)
        if (state->kept[i].used && same(state->kept[i].user, account)
            && (collection.size == 0 || same(state->kept[i].collection, collection)))
            state->kept[i].used = false;
    if (collection.size == 0)
        memset(state->revs, 0, sizeof(state->revs));
    else
        state->revs[collection_index(collection)] = 0;
    ++state->generation;
    ++state->erased;
    return put_generation(state, sink);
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

/* Never the same bytes twice: two generations must differ */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    static uint32_t drawn;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(0x30 + (drawn++ * 7 + i * 13) % 90);
    return LANTERN_OK;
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
    lantern_sync_store* sync;
    lantern_server* server;
} rig;

typedef enum store_kind
{
    STORE_NONE,
    STORE_CALLBACKS,
    STORE_MEMORY
} store_kind;

/* mira holds the scopes of sync and admin, noor the library alone. */
static bool rig_open(rig* r, store_kind kind, uint32_t item_limit)
{
    memset(r, 0, sizeof(*r));
    r->state.generation                       = 1;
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
    static const char* const mira_scopes[]    = { "library", "sync.read", "sync.write", "admin" };
    static const char* const noor_scopes[]    = { "library" };
    lantern_account_info mira                 = LANTERN_INIT(lantern_account_info);
    mira.name                                 = "mira";
    mira.scopes                               = mira_scopes;
    mira.scope_count                          = 4;
    lantern_account_info noor                 = LANTERN_INIT(lantern_account_info);
    noor.name                                 = "noor";
    noor.scopes                               = noor_scopes;
    noor.scope_count                          = 1;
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
    lantern_sync_callbacks store              = LANTERN_INIT(lantern_sync_callbacks);
    store.user                                = &r->state;
    store.item_limit                          = item_limit;
    store.overview                            = cb_overview;
    store.read                                = cb_read;
    store.write                               = cb_write;
    store.erase                               = cb_erase;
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
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, mira_token, mira_name, device, mira_scopes,
                          4, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, noor_token, noor_name, device, noor_scopes,
                          1, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error);
    if (!built)
        return false;
    if (kind == STORE_CALLBACKS)
        built = CHECK_CALL(
            lantern_sync_store_create(&store, &r->allocator, &r->sync, &error), LANTERN_OK, &error);
    else if (kind == STORE_MEMORY)
        built = CHECK_CALL(
            lantern_sync_store_create_memory(r->random, item_limit, &r->allocator, &r->sync, &error),
            LANTERN_OK, &error);
    options.accounts = r->accounts;
    options.sync     = r->sync;
    return built
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_sync_store_free(r->sync);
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

/* The generation of the account, copied from the overview */
static bool generation_of(rig* r, char* out, size_t size)
{
    lantern_server_response* response = NULL;
    if (ask(r, "GET", BASE "/v1/sync", MIRA, NULL, &response) != LANTERN_OK)
        return false;
    const lantern_str body = lantern_server_response_body(response);
    const char* at         = body.data == NULL ? NULL : strstr(body.data, "\"generation\":\"");
    bool found             = false;
    if (at != NULL)
    {
        at += strlen("\"generation\":\"");
        const char* end = strchr(at, '"');
        if (end != NULL && (size_t)(end - at) < size)
        {
            memcpy(out, at, (size_t)(end - at));
            out[end - at] = '\0';
            found         = true;
        }
    }
    lantern_server_response_free(response);
    return found;
}

#define WISH(key, title, updated)                                                                            \
    "{\"key\":\"" key "\",\"value\":{\"platform\":\"switch\",\"title_id\":\"" title                          \
    "\"},\"updated\":\"" updated "\"}"

static void patch(rig* r, const char* collection, const char* generation, const char* items,
    const char* token, int expected, lantern_server_response** out)
{
    char target[64];
    char body[1024];
    snprintf(target, sizeof(target), BASE "/v1/sync/%s", collection);
    snprintf(body, sizeof(body), "{\"schema\":1,\"generation\":\"%s\",\"items\":[%s]}", generation, items);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(r, "PATCH", target, token, body, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == expected);
    if (out != NULL)
        *out = response;
    else
        lantern_server_response_free(response);
}

static void exercise_a_store(rig* r)
{
    lantern_server_response* response = NULL;
    /* Nothing kept yet: the account's generation, and empty collections */
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync", MIRA, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"wishes\":{\"rev\":0,\"items\":0}"));
    lantern_server_response_free(response);
    char generation[64];
    REQUIRE(generation_of(r, generation, sizeof(generation)));
    /* An account without the scopes of sync, or none, has no sync data */
    CHECK(status_of(r, "GET", BASE "/v1/sync", NOOR, NULL) == 403);
    CHECK(status_of(r, "GET", BASE "/v1/sync", NULL, NULL) != 200);
    CHECK(status_of(r, "GET", BASE "/v1/sync/nothing", MIRA, NULL) == 404);
    /* A wish, written: the collection takes revision 1 */
    patch(r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-01T10:00:00.000Z"), MIRA, 200, &response);
    CHECK(body_has(response, "\"rev\":1"));
    CHECK(body_has(response, WISH_KEY));
    lantern_server_response_free(response);
    /* The merge rule: the older item sent is not kept, the collection stays at revision 1 */
    patch(r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-08-01T10:00:00.000Z"), MIRA, 200, &response);
    CHECK(body_has(response, "\"rev\":1"));
    CHECK(body_has(response, "2026-09-01T10:00:00.000Z"));
    lantern_server_response_free(response);
    /* Another generation: the data was deleted since */
    patch(r, "wishes", "g_elsewhere", WISH(WISH_KEY, LAMP, "2026-09-02T10:00:00.000Z"), MIRA, 409, NULL);
    /* Another account has no scope to write; an item of the wrong form is refused */
    patch(r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-02T10:00:00.000Z"), NOOR, 403, NULL);
    patch(r, "wishes", generation, WISH("switch/" MOON, LAMP, "2026-09-02T10:00:00.000Z"), MIRA, 400, NULL);
    /* Read back: the overview and the collection */
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync", MIRA, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"wishes\":{\"rev\":1,\"items\":1}"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync/wishes", MIRA, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, WISH_KEY));
    lantern_server_response_free(response);
    /* A deletion takes the next revision; the collection no longer shows the wish, `since` shows the deletion
     */
    patch(r, "wishes", generation,
        "{\"key\":\"" WISH_KEY "\",\"deleted\":true,\"updated\":\"2026-09-03T10:00:00.000Z\"}", MIRA, 200,
        &response);
    CHECK(body_has(response, "\"rev\":2"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync/wishes", MIRA, NULL, &response), LANTERN_OK);
    CHECK(!body_has(response, WISH_KEY));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync/wishes?since=1", MIRA, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, WISH_KEY));
    CHECK(body_has(response, "\"deleted\":true"));
    lantern_server_response_free(response);
    CHECK(status_of(r, "GET", BASE "/v1/sync/wishes?since=9", MIRA, NULL) == 400);
    /* Erasing gives the account a new generation, and the old one is refused */
    patch(r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-04T10:00:00.000Z"), MIRA, 200, NULL);
    CHECK(status_of(r, "DELETE", BASE "/v1/sync", MIRA, NULL) == 204);
    char fresh[64];
    REQUIRE(generation_of(r, fresh, sizeof(fresh)));
    CHECK(strcmp(generation, fresh) != 0);
    patch(r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-05T10:00:00.000Z"), MIRA, 409, NULL);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync/wishes", MIRA, NULL, &response), LANTERN_OK);
    CHECK(!body_has(response, WISH_KEY));
    lantern_server_response_free(response);
    /* One collection alone: the other keeps its items */
    patch(r, "wishes", fresh, WISH(WISH_KEY, LAMP, "2026-09-06T10:00:00.000Z"), MIRA, 200, NULL);
    CHECK(status_of(r, "DELETE", BASE "/v1/sync/installed", MIRA, NULL) == 204);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/sync", MIRA, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"wishes\":{\"rev\":1,\"items\":1}"));
    lantern_server_response_free(response);
}

static void the_apps_callbacks_keep_the_sync_data(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS, 0));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"sync_items\":10000"));
    lantern_server_response_free(response);
    exercise_a_store(&r);
    CHECK(r.state.overviews >= 4);
    CHECK(r.state.reads >= 4);
    CHECK(r.state.writes == 4);
    CHECK(r.state.erased == 2);
    /* Deleting an account erases its sync data (§ 20.5, L-20.5-3) */
    CHECK(status_of(&r, "DELETE", BASE "/v1/admin/users/noor?confirm=noor", MIRA, NULL) == 204);
    CHECK(r.state.forgotten == 1);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void the_librarys_own_store_keeps_it_in_memory(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY, 0));
    exercise_a_store(&r);
    rig_close(&r);
}

static void a_collection_holds_the_items_the_limit_allows(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY, 1));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"sync_items\":1"));
    lantern_server_response_free(response);
    char generation[64];
    REQUIRE(generation_of(&r, generation, sizeof(generation)));
    patch(&r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-01T10:00:00.000Z"), MIRA, 200, NULL);
    patch(&r, "wishes", generation, WISH("switch/" MOON, MOON, "2026-09-01T10:00:00.000Z"), MIRA, 413, NULL);
    rig_close(&r);
}

static void a_server_without_a_store_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_NONE, 0));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(!body_has(response, "sync_items"));
    lantern_server_response_free(response);
    CHECK(status_of(&r, "GET", BASE "/v1/sync", MIRA, NULL) == 404);
    CHECK(status_of(&r, "GET", BASE "/v1/sync/wishes", MIRA, NULL) == 404);
    rig_close(&r);
}

static void sync_needs_accounts(void)
{
    counting_allocator counter                = { 0, 0, 0 };
    lantern_allocator allocator               = counting_allocator_make(&counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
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
    lantern_sync_store* store                 = NULL;
    REQUIRE_CALL(lantern_random_create(&random_callbacks, &allocator, &random, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_clock_create(&clock_callbacks, &allocator, &clock, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_library_create(&callbacks, &allocator, &library, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_sync_store_create_memory(random, 0, &allocator, &store, &error), LANTERN_OK, &error);
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.sync                   = store;
    CHECK_STATUS(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    lantern_library_free(library);
    lantern_sync_store_free(store);
    lantern_sync_store_free(NULL);
    lantern_clock_free(clock);
    lantern_random_free(random);
    CHECK(counter.live == 0);
}

static void a_store_must_be_made_right(void)
{
    counting_allocator counter   = { 0, 0, 0 };
    lantern_allocator allocator  = counting_allocator_make(&counter);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_sync_store* store    = (lantern_sync_store*)&counter;
    lantern_sync_callbacks given = LANTERN_INIT(lantern_sync_callbacks);
    given.overview               = cb_overview;
    CHECK_STATUS(lantern_sync_store_create(&given, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    given.read       = cb_read;
    given.write      = cb_write;
    given.erase      = cb_erase;
    given.forget     = cb_forget;
    given.item_limit = 100001;
    CHECK_STATUS(lantern_sync_store_create(&given, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_store_create(NULL, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_store_create_memory(NULL, 0, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_store_create_memory(NULL, 0, &allocator, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_sink_set_generation(NULL, (lantern_str) { "g_a", 3 }), LANTERN_ERROR_USAGE);
    CHECK_STATUS(
        lantern_sync_sink_add_collection(NULL, (lantern_str) { "wishes", 6 }, 1, 1), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_sink_set_rev(NULL, 1, 0), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_sink_add_item(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK(counter.live == 0);
}

/* What the callbacks put where it does not belong, or leave out, is told as usage or as a 500 */
static lantern_status cb_item_in_an_overview(
    void* user, lantern_str account, int64_t now, lantern_sync_sink* sink, lantern_error* error)
{
    (void)user;
    (void)account;
    (void)now;
    (void)error;
    lantern_stored_sync_item item = LANTERN_INIT(lantern_stored_sync_item);
    item.key                      = "a";
    item.updated                  = "2026-09-01T10:00:00.000Z";
    CHECK_STATUS(lantern_sync_sink_add_item(sink, &item), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_sink_set_rev(sink, 1, 0), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_sync_sink_set_generation(sink, (lantern_str) { "", 0 }), LANTERN_ERROR_USAGE);
    return LANTERN_OK; /* and no generation */
}

static void a_store_that_forgets_the_generation_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_NONE, 0));
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_sync_callbacks given = LANTERN_INIT(lantern_sync_callbacks);
    given.overview               = cb_item_in_an_overview;
    given.read                   = cb_read;
    given.write                  = cb_write;
    given.erase                  = cb_erase;
    given.forget                 = cb_forget;
    REQUIRE_CALL(lantern_sync_store_create(&given, &r.allocator, &r.sync, &error), LANTERN_OK, &error);
    lantern_server_free(r.server);
    r.server                       = NULL;
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.accounts               = r.accounts;
    options.sync                   = r.sync;
    REQUIRE_CALL(
        lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &r.server, &error),
        LANTERN_OK, &error);
    CHECK(status_of(&r, "GET", BASE "/v1/sync", MIRA, NULL) == 500);
    rig_close(&r);
}

static void a_failing_callback_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS, 0));
    char generation[64];
    REQUIRE(generation_of(&r, generation, sizeof(generation)));
    r.state.failing = LANTERN_ERROR_LIMIT;
    CHECK(status_of(&r, "GET", BASE "/v1/sync", MIRA, NULL) == 500);
    CHECK(status_of(&r, "GET", BASE "/v1/sync/wishes", MIRA, NULL) == 500);
    patch(&r, "wishes", generation, WISH(WISH_KEY, LAMP, "2026-09-01T10:00:00.000Z"), MIRA, 500, NULL);
    CHECK(status_of(&r, "DELETE", BASE "/v1/sync", MIRA, NULL) == 500);
    r.state.failing = LANTERN_OK;
    CHECK(status_of(&r, "GET", BASE "/v1/sync", MIRA, NULL) == 200);
    rig_close(&r);
}

const test_case sync_server_tests[] = {
    { "sync: the app's callbacks keep it", the_apps_callbacks_keep_the_sync_data },
    { "sync: the library's own store keeps it in memory", the_librarys_own_store_keeps_it_in_memory },
    { "sync: a collection holds the items the limit allows", a_collection_holds_the_items_the_limit_allows },
    { "sync: a server without a store offers none", a_server_without_a_store_offers_none },
    { "sync: needs accounts", sync_needs_accounts },
    { "sync: a store must be made right", a_store_must_be_made_right },
    { "sync: a store that forgets the generation is a 500", a_store_that_forgets_the_generation_is_a_500 },
    { "sync: a failing callback is a 500", a_failing_callback_is_a_500 },
};
const size_t sync_server_test_count = sizeof(sync_server_tests) / sizeof(sync_server_tests[0]);
