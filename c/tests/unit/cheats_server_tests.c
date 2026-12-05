/* The cheat sets (§ 10) of a library of callbacks, served through the C API (lantern_server_*): what is
 * listed and read, what a client with the scope cheats.write writes, replaces and deletes, what is not
 * offered is not, and a bad entry or a failing callback is told. Every name here is made up (Frostline). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define SETS_MAX 8
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define NOOR "et_noor-0123456789abcdef0123456789abcdef"

typedef struct stored_set
{
    bool used;
    char id[32];
    char title_id[32];
    char build_id[32];
    char source[32];
    char note[32];
    char text[128];
} stored_set;

typedef struct cheat_state
{
    stored_set sets[SETS_MAX];
    int listed;
    int written;
    int deleted;
    char last_replacing[32];
    char last_text[128];
    lantern_status failing;
    bool bad_entry;
    lantern_status entry_status;
    int released;
} cheat_state;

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

static void release_state(void* user)
{
    ++((cheat_state*)user)->released;
}

static lantern_status put_set(cheat_state* state, lantern_cheat_sink* sink, const stored_set* set)
{
    lantern_cheat_entry entry = LANTERN_INIT(lantern_cheat_entry);
    entry.id                  = state->bad_entry ? "" : set->id;
    entry.platform            = "switch";
    entry.title_id            = set->title_id;
    entry.build_id            = set->build_id;
    entry.source              = set->source;
    entry.note                = set->note;
    entry.updated             = "2026-10-29T08:00:00Z";
    entry.size                = strlen(set->text);
    lantern_sha256((const uint8_t*)set->text, entry.size, entry.sha256);
    state->entry_status = lantern_cheat_sink_add(sink, &entry);
    return state->entry_status;
}

static lantern_status cheats(void* user, lantern_cheat_sink* sink, lantern_error* error)
{
    cheat_state* state = user;
    ++state->listed;
    if (state->failing != LANTERN_OK)
    {
        lantern_error_set(error, state->failing, "the shelf is down");
        return state->failing;
    }
    for (size_t i = 0; i < SETS_MAX; ++i)
    {
        if (!state->sets[i].used)
            continue;
        const lantern_status status = put_set(state, sink, &state->sets[i]);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

typedef struct text_view
{
    const char* text;
} text_view;

static lantern_status text_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const text_view* view = user;
    const size_t length   = strlen(view->text);
    if (offset >= length)
    {
        *read = 0;
        return LANTERN_OK;
    }
    size_t take = size;
    if (take > length - (size_t)offset)
        take = length - (size_t)offset;
    memcpy(out, view->text + offset, take);
    *read = take;
    return LANTERN_OK;
}

static stored_set* find_set(cheat_state* state, lantern_str id)
{
    for (size_t i = 0; i < SETS_MAX; ++i)
    {
        if (state->sets[i].used && strlen(state->sets[i].id) == id.size
            && memcmp(state->sets[i].id, id.data, id.size) == 0)
            return &state->sets[i];
    }
    return NULL;
}

static lantern_status cheat_file(void* user, lantern_str id, lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    cheat_state* state = user;
    stored_set* set    = find_set(state, id);
    if (set == NULL)
        return LANTERN_OK;
    static text_view view;
    view.text              = set->text;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = strlen(set->text);
    lantern_sha256((const uint8_t*)set->text, info.size, info.sha256);
    info.content_type                    = "text/plain; charset=utf-8";
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = &view;
    reader.read                          = text_read;
    return lantern_file_sink_set(sink, &info, &reader);
}

static lantern_status write_cheat(void* user, const lantern_cheat_write* write, lantern_str replacing,
    lantern_cheat_sink* sink, lantern_error* error)
{
    (void)error;
    cheat_state* state = user;
    ++state->written;
    snprintf(state->last_replacing, sizeof(state->last_replacing), "%.*s", (int)replacing.size,
        replacing.data == NULL ? "" : replacing.data);
    snprintf(state->last_text, sizeof(state->last_text), "%s", write->text);
    stored_set* set = NULL;
    if (replacing.size > 0)
        set = find_set(state, replacing);
    else
    {
        for (size_t i = 0; i < SETS_MAX && set == NULL; ++i)
            if (!state->sets[i].used)
                set = &state->sets[i];
        if (set != NULL)
        {
            set->used = true;
            snprintf(set->id, sizeof(set->id), "cs_made%zu", (size_t)(set - state->sets));
            snprintf(set->title_id, sizeof(set->title_id), "%s", write->title_id);
            snprintf(set->build_id, sizeof(set->build_id), "%s", write->build_id);
            snprintf(set->source, sizeof(set->source), "%s", write->source);
        }
    }
    if (set == NULL)
        return LANTERN_ERROR_USAGE;
    snprintf(set->note, sizeof(set->note), "%s", write->note);
    snprintf(set->text, sizeof(set->text), "%s", write->text);
    return put_set(state, sink, set);
}

static lantern_status delete_cheat(void* user, lantern_str id, bool* found, lantern_error* error)
{
    (void)error;
    cheat_state* state = user;
    ++state->deleted;
    stored_set* set = find_set(state, id);
    *found          = set != NULL;
    if (set != NULL)
        set->used = false;
    return LANTERN_OK;
}

static void seed(cheat_state* state)
{
    static const struct
    {
        const char* id;
        const char* title_id;
        const char* build_id;
        const char* source;
        const char* note;
        const char* text;
    } sets[] = {
        { "cs_lamp1", "0100AB1200010000", "AB12CD34EF560789", "Community list", "Endless lamp oil",
            "[Endless lamp oil]\n04000000 0011A0B0 00000063\n" },
        { "cs_lamp2", "0100AB1200010000", "AB12CD34EF560789", "Mira", "",
            "[Slow comets]\n04000000 0011A0C8 00000001\n" },
        { "cs_moon1", "0100CD3400020000", "0123456789ABCDEF", "Community list", "",
            "[Moon jump]\n04000000 00ABC010 0000FFFF\n" },
    };
    for (size_t i = 0; i < 3; ++i)
    {
        stored_set* set = &state->sets[i];
        set->used       = true;
        snprintf(set->id, sizeof(set->id), "%s", sets[i].id);
        snprintf(set->title_id, sizeof(set->title_id), "%s", sets[i].title_id);
        snprintf(set->build_id, sizeof(set->build_id), "%s", sets[i].build_id);
        snprintf(set->source, sizeof(set->source), "%s", sets[i].source);
        snprintf(set->note, sizeof(set->note), "%s", sets[i].note);
        snprintf(set->text, sizeof(set->text), "%s", sets[i].text);
    }
}

static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    memset(out, 0x5a, size);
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
    cheat_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_server* server;
} rig;

/* `offered`: the library gives cheats; `writes`: and takes them. The store: mira holds cheats.write, noor
 * reads. */
static bool rig_open(rig* r, bool offered, bool writes)
{
    memset(r, 0, sizeof(*r));
    seed(&r->state);
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                            = &r->state;
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    callbacks.release                         = release_state;
    if (offered)
    {
        callbacks.cheats     = cheats;
        callbacks.cheat_file = cheat_file;
    }
    if (offered && writes)
    {
        callbacks.write_cheat  = write_cheat;
        callbacks.delete_cheat = delete_cheat;
    }
    static const char* const origins[]     = { "https://app.example.org" };
    static const char* const mira_scopes[] = { "library", "cheats", "cheats.write" };
    static const char* const noor_scopes[] = { "library", "cheats" };
    lantern_account_info mira              = LANTERN_INIT(lantern_account_info);
    mira.name                              = "mira";
    mira.scopes                            = mira_scopes;
    mira.scope_count                       = 3;
    lantern_account_info noor              = LANTERN_INIT(lantern_account_info);
    noor.name                              = "noor";
    noor.scopes                            = noor_scopes;
    noor.scope_count                       = 2;
    const lantern_str mira_token           = { MIRA, strlen(MIRA) };
    const lantern_str noor_token           = { NOOR, strlen(NOOR) };
    const lantern_str mira_name            = { "mira", 4 };
    const lantern_str noor_name            = { "noor", 4 };
    const lantern_str device               = { "Phone", 5 };
    lantern_server_options options         = LANTERN_INIT(lantern_server_options);
    options.uid                            = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                           = "Frostline shelf";
    options.base                           = BASE;
    options.cors_origins                   = origins;
    options.cors_origin_count              = 1;
    return CHECK_CALL(lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK,
               &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_account_store_create_memory(&r->allocator, &r->accounts, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &mira, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &noor, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, mira_token, mira_name, device, mira_scopes,
                          3, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, noor_token, noor_name, device, noor_scopes,
                          2, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && ((options.accounts = r->accounts), true)
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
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

#define WRITE_BODY(text)                                                                                     \
    "{\"schema\":1,\"platform\":\"switch\",\"title_id\":\"0100EF5600030000\",\"build_id\":"                  \
    "\"0123456789ABCDEF\",\"source\":\"Mira\",\"note\":\"Tide\",\"text\":\"" text "\"}"

static void cheat_sets_are_listed_and_read(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"cheats\":1"));
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/cheats", NULL, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"cs_lamp1\""));
    CHECK(body_has(response, "\"cs_lamp2\""));
    CHECK(body_has(response, "\"cs_moon1\""));
    CHECK(body_has(response, "\"build_id\":\"AB12CD34EF560789\""));
    CHECK(body_has(response, "\"note\":\"Endless lamp oil\""));
    CHECK(r.state.entry_status == LANTERN_OK);
    lantern_server_response_free(response);

    /* The server narrows them by title and build itself */
    REQUIRE_STATUS(
        ask(&r, "GET", BASE "/v1/cheats?title_id=0100CD3400020000", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"cs_moon1\""));
    CHECK(!body_has(response, "\"cs_lamp1\""));
    lantern_server_response_free(response);

    /* The text of a set: a file of its size and SHA-256 */
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/cheats/cs_moon1", NULL, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    uint64_t length = 0;
    REQUIRE(lantern_server_response_file(response, &length));
    CHECK(length == strlen("[Moon jump]\n04000000 00ABC010 0000FFFF\n"));
    uint8_t text[128];
    size_t got          = 0;
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK_CALL(
        lantern_server_response_read_file(response, 0, text, sizeof(text), &got, &error), LANTERN_OK, &error);
    CHECK(got == length);
    CHECK(memcmp(text, "[Moon jump]", 11) == 0);
    lantern_server_response_free(response);

    /* A set it has not is a 404 */
    CHECK(status_of(&r, "GET", BASE "/v1/cheats/cs_nothing", NULL, NULL) == 404);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void a_client_with_the_scope_writes_replaces_and_deletes(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, true));
    /* Nobody, and a client without cheats.write, may not */
    const int refused = status_of(
        &r, "POST", BASE "/v1/cheats", NULL, WRITE_BODY("[Tide]\\n04000000 00000001 00000002\\n"));
    CHECK(refused == 401 || refused == 403);
    CHECK(status_of(&r, "POST", BASE "/v1/cheats", NOOR, WRITE_BODY("[Tide]\\n04000000 00000001 00000002\\n"))
        == 403);
    CHECK(r.state.written == 0);

    /* Mira writes a set: the library keeps it as the server checked it, the server answers what it kept */
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "POST", BASE "/v1/cheats", MIRA,
                       WRITE_BODY("[Tide]\\n04000000 00000001 00000002\\n"), &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"id\":\"cs_made3\""));
    CHECK(body_has(response, "\"source\":\"Mira\""));
    CHECK(body_has(response, "\"size\":34"));
    lantern_server_response_free(response);
    CHECK(r.state.written == 1);
    CHECK(r.state.last_replacing[0] == '\0');
    CHECK(strcmp(r.state.last_text, "[Tide]\n04000000 00000001 00000002\n") == 0);

    /* The same set again is a conflict the server finds before the library */
    CHECK(status_of(&r, "POST", BASE "/v1/cheats", MIRA, WRITE_BODY("[Tide]\\n04000000 00000001 00000002\\n"))
        == 409);
    CHECK(r.state.written == 1);

    /* PUT replaces its text: the library is told which set */
    CHECK(status_of(&r, "PUT", BASE "/v1/cheats/cs_made3", MIRA,
              WRITE_BODY("[Tide, again]\\n04000000 00000003 00000004\\n"))
        == 204);
    CHECK(r.state.written == 2);
    CHECK(strcmp(r.state.last_replacing, "cs_made3") == 0);
    CHECK(strcmp(r.state.last_text, "[Tide, again]\n04000000 00000003 00000004\n") == 0);
    CHECK(status_of(&r, "PUT", BASE "/v1/cheats/cs_nothing", MIRA, WRITE_BODY("x")) == 404);

    /* A body the server refuses does not reach the library */
    CHECK(
        status_of(&r, "POST", BASE "/v1/cheats", MIRA,
            "{\"schema\":1,\"platform\":\"switch\",\"title_id\":\"nope\",\"source\":\"Mira\",\"text\":\"x\"}")
        == 400);
    CHECK(r.state.written == 2);

    CHECK(status_of(&r, "DELETE", BASE "/v1/cheats/cs_made3", NOOR, NULL) == 403);
    CHECK(status_of(&r, "DELETE", BASE "/v1/cheats/cs_made3", MIRA, NULL) == 204);
    CHECK(status_of(&r, "GET", BASE "/v1/cheats/cs_made3", NULL, NULL) == 404);
    CHECK(status_of(&r, "DELETE", BASE "/v1/cheats/cs_made3", MIRA, NULL) == 404);
    rig_close(&r);
}

static void a_library_that_takes_no_write_answers_405(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, false));
    CHECK(status_of(&r, "POST", BASE "/v1/cheats", MIRA, WRITE_BODY("[Tide]\\n04000000 00000001 00000002\\n"))
        == 405);
    CHECK(status_of(&r, "GET", BASE "/v1/cheats", NULL, NULL) == 200);
    rig_close(&r);
}

static void a_library_without_cheats_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, false, false));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"cheats\":0"));
    lantern_server_response_free(response);
    CHECK(status_of(&r, "GET", BASE "/v1/cheats", NULL, NULL) == 404);
    CHECK(r.state.listed == 0);
    rig_close(&r);
}

static void a_bad_entry_or_a_failing_callback_is_told(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, true));
    r.state.bad_entry = true;
    CHECK(status_of(&r, "GET", BASE "/v1/cheats", NULL, NULL) == 500);
    CHECK(r.state.entry_status == LANTERN_ERROR_USAGE);
    r.state.bad_entry = false;
    r.state.failing   = LANTERN_ERROR_LIMIT;
    CHECK(status_of(&r, "GET", BASE "/v1/cheats", NULL, NULL) == 500);
    CHECK_STATUS(lantern_cheat_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

const test_case cheats_server_tests[] = {
    { "cheats: listed and read", cheat_sets_are_listed_and_read },
    { "cheats: written, replaced and deleted with the scope",
        a_client_with_the_scope_writes_replaces_and_deletes },
    { "cheats: a library that takes no write answers 405", a_library_that_takes_no_write_answers_405 },
    { "cheats: a library without them offers none", a_library_without_cheats_offers_none },
    { "cheats: a bad entry or a failing callback is told", a_bad_entry_or_a_failing_callback_is_told },
};
const size_t cheats_server_test_count = sizeof(cheats_server_tests) / sizeof(cheats_server_tests[0]);
