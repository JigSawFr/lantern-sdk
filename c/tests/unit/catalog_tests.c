/* The titles, their images, the sections and the change journal of a library of callbacks, served
 * through the C API (lantern_server_*): what a request asks for reaches the
 * library, what it gives is served, what is not offered is not, and a bad
 * entry or a failing callback is told. Every name and game here is made up
 * (Frostline Tales). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
static const uint8_t icon_bytes[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };

typedef struct catalog_state
{
    int titles_calls;
    int sections_calls;
    int journal_calls;
    uint64_t last_after;
    char last_platform[32];
    bool bad_journal;
    char last_languages[64];
    lantern_status titles_status;
    bool bad_title;
    lantern_status entry_status;
    int released;
} catalog_state;

static lantern_status no_platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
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

static void remember(catalog_state* state, lantern_str languages)
{
    size_t size = languages.size < sizeof(state->last_languages) - 1 ? languages.size
                                                                     : sizeof(state->last_languages) - 1;
    memcpy(state->last_languages, languages.data, size);
    state->last_languages[size] = '\0';
}

static lantern_status titles(
    void* user, lantern_str languages, lantern_title_sink* sink, lantern_error* error)
{
    catalog_state* state = user;
    ++state->titles_calls;
    remember(state, languages);
    if (state->titles_status != LANTERN_OK)
    {
        lantern_error_set(error, state->titles_status, "the catalog is down");
        return state->titles_status;
    }
    const char* const genres[]           = { "adventure", "puzzle" };
    const lantern_rating_entry ratings[] = { { "ESRB", "E" } };
    lantern_image_entry icon             = LANTERN_INIT(lantern_image_entry);
    icon.url                             = BASE "/v1/media/icon.png";
    icon.has_width                       = true;
    icon.width                           = 1;
    icon.has_external                    = true;
    icon.external                        = false;
    lantern_title_entry entry            = LANTERN_INIT(lantern_title_entry);
    entry.platform                       = "switch";
    entry.title_id                       = "0100AB1200010000";
    entry.language                       = "fr";
    entry.name                           = state->bad_title ? "" : "Contes de Frostline";
    entry.publisher                      = "Northwind Toys";
    entry.genres                         = genres;
    entry.genre_count                    = 2;
    entry.has_players                    = true;
    entry.has_players_min                = true;
    entry.players_min                    = 1;
    entry.has_players_max                = true;
    entry.players_max                    = 4;
    entry.ratings                        = ratings;
    entry.rating_count                   = 1;
    entry.summary                        = "Un conte d'hiver.";
    entry.icon                           = &icon;
    entry.video_url                      = "https://video.example.org/frostline";
    entry.video_external                 = true;
    state->entry_status                  = lantern_title_sink_add(sink, &entry);
    return state->entry_status;
}

static lantern_status read_icon(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)user;
    (void)error;
    size_t take = 0;
    if (offset < sizeof(icon_bytes))
    {
        take = size < sizeof(icon_bytes) - (size_t)offset ? size : sizeof(icon_bytes) - (size_t)offset;
        memcpy(out, icon_bytes + offset, take);
    }
    *read = take;
    return LANTERN_OK;
}

static lantern_status media(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    if (!STR_EQ(name, "icon.png"))
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = sizeof(icon_bytes);
    info.content_type      = "image/png";
    lantern_sha256(icon_bytes, sizeof(icon_bytes), info.sha256);
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.read                          = read_icon;
    return lantern_file_sink_set(sink, &info, &reader);
}

static lantern_status sections(
    void* user, lantern_str languages, lantern_section_sink* sink, lantern_error* error)
{
    (void)error;
    catalog_state* state = user;
    ++state->sections_calls;
    remember(state, languages);
    const char* const apps[]    = { "a_frostline" };
    lantern_section_entry entry = LANTERN_INIT(lantern_section_entry);
    entry.id                    = "winter";
    entry.title                 = "Hiver";
    entry.apps                  = apps;
    entry.app_count             = 1;
    lantern_status status       = lantern_section_sink_add(sink, &entry);
    if (status != LANTERN_OK)
        return status;
    entry.id = ""; /* a shelf without an id is refused */
    return lantern_section_sink_add(sink, &entry) == LANTERN_ERROR_USAGE ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

/* A journal at position 5, the first change at 3: a token before that is too old. One title (Frostline) and
 * one app are added, one title and one app removed, whatever the position */
static lantern_status journal_position(void* user, lantern_journal_position_sink* sink, lantern_error* error)
{
    (void)error;
    catalog_state* state = user;
    ++state->journal_calls;
    return lantern_journal_position_set(sink, state->bad_journal ? "" : "epoch-one", 5, 3);
}

static void remember_after(catalog_state* state, uint64_t after, lantern_str platform)
{
    state->last_after = after;
    size_t size
        = platform.size < sizeof(state->last_platform) - 1 ? platform.size : sizeof(state->last_platform) - 1;
    memcpy(state->last_platform, platform.data, size);
    state->last_platform[size] = '\0';
}

static lantern_status app_changes(
    void* user, uint64_t after, lantern_str platform, lantern_app_changes_sink* sink, lantern_error* error)
{
    (void)error;
    remember_after(user, after, platform);
    lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
    entry.id                = "a_frostline";
    entry.platform          = "switch";
    entry.title_id          = "0100AB1200010000";
    entry.app_id            = "0100AB1200010000";
    entry.type              = "base";
    entry.version_code      = 1;
    entry.name              = "Frostline Tales";
    entry.format            = "nsp";
    entry.file_name         = "f_frostline";
    lantern_status status   = lantern_app_changes_sink_added(sink, &entry);
    if (status != LANTERN_OK)
        return status;
    CHECK_STATUS(lantern_app_changes_sink_removed(sink, ""), LANTERN_ERROR_USAGE);
    return lantern_app_changes_sink_removed(sink, "a_thawed");
}

static lantern_status title_changes(void* user, uint64_t after, lantern_str platform, lantern_str languages,
    lantern_title_changes_sink* sink, lantern_error* error)
{
    (void)error;
    catalog_state* state = user;
    remember_after(state, after, platform);
    remember(state, languages);
    lantern_title_entry title = LANTERN_INIT(lantern_title_entry);
    title.platform            = "switch";
    title.title_id            = "0100AB1200010000";
    title.name                = "Contes de Frostline";
    lantern_status status     = lantern_title_changes_sink_added(sink, &title);
    if (status != LANTERN_OK)
        return status;
    CHECK_STATUS(lantern_title_changes_sink_removed(sink, "switch", ""), LANTERN_ERROR_USAGE);
    status = lantern_title_changes_sink_removed(sink, "switch", "0100AB12000FFFFF");
    if (status != LANTERN_OK)
        return status;
    return after == 3 ? lantern_title_changes_sink_more(sink, 4) : LANTERN_OK;
}

static void release_catalog(void* user)
{
    ++((catalog_state*)user)->released;
}

static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(i * 37U + 11U);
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
    catalog_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} rig;

/* `offered`: whether the library has titles, media and sections at all; `journal`: whether it keeps a journal
 */
static bool rig_open_with(rig* r, bool offered, bool journal)
{
    memset(r, 0, sizeof(*r));
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                            = &r->state;
    callbacks.platforms                       = no_platforms;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    callbacks.release                         = release_catalog;
    if (offered)
    {
        callbacks.titles   = titles;
        callbacks.media    = media;
        callbacks.sections = sections;
    }
    if (journal)
    {
        callbacks.journal_position = journal_position;
        callbacks.app_changes      = app_changes;
        callbacks.title_changes    = title_changes;
    }
    static const char* const origins[] = { "https://app.example.org" };
    lantern_server_options options     = LANTERN_INIT(lantern_server_options);
    options.uid                        = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                       = "Frostline shelf";
    options.base                       = BASE;
    options.cors_origins               = origins;
    options.cors_origin_count          = 1;
    return CHECK_CALL(lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK,
               &error)
        && CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        && CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error);
}

static bool rig_open(rig* r, bool offered)
{
    return rig_open_with(r, offered, false);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

static lantern_status ask(
    const rig* r, const char* target, const char* language, lantern_server_response** out)
{
    lantern_header header;
    header.name.data               = "Accept-Language";
    header.name.size               = strlen(header.name.data);
    header.value.data              = language;
    header.value.size              = language == NULL ? 0 : strlen(language);
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method.data            = "GET";
    request.method.size            = 3;
    request.target.data            = target;
    request.target.size            = strlen(target);
    request.headers                = language == NULL ? NULL : &header;
    request.header_count           = language == NULL ? 0 : 1;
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

static void titles_are_served(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"titles\":1"));
    CHECK(body_has(response, "\"sections\":1"));
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/0100AB1200010000?platform=switch", "fr-CA, en;q=0.5", &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"name\":\"Contes de Frostline\""));
    CHECK(body_has(response, "\"publisher\":\"Northwind Toys\""));
    CHECK(body_has(response, "\"genres\":[\"adventure\",\"puzzle\"]"));
    CHECK(body_has(response, "\"ESRB\""));
    CHECK(body_has(response, "\"max\":4"));
    CHECK(body_has(response, BASE "/v1/media/icon.png"));
    CHECK(body_has(response, "https://video.example.org/frostline"));
    /* The request's Accept-Language reaches the library as written */
    CHECK(strcmp(r.state.last_languages, "fr-CA, en;q=0.5") == 0);
    CHECK(r.state.entry_status == LANTERN_OK);
    lantern_server_response_free(response);

    /* Another title, which the server filters out itself */
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/0100FFFFFFFFFFFF?platform=switch", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/sections", "fr", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(r.state.sections_calls >= 1);
    CHECK(strcmp(r.state.last_languages, "fr") == 0);
    lantern_server_response_free(response);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void an_image_is_served_by_its_name(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, BASE "/v1/media/icon.png", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    uint8_t got[sizeof(icon_bytes)] = { 0 };
    size_t size                     = 0;
    lantern_error error             = LANTERN_INIT(lantern_error);
    CHECK_CALL(
        lantern_server_response_read_file(response, 0, got, sizeof(got), &size, &error), LANTERN_OK, &error);
    CHECK(size == sizeof(icon_bytes));
    CHECK(memcmp(got, icon_bytes, sizeof(icon_bytes)) == 0);
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/media/other.png", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_library_without_them_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, false));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"titles\":0"));
    CHECK(body_has(response, "\"sections\":0"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/sections", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    CHECK(r.state.titles_calls == 0);
    rig_close(&r);
}

static void a_failing_or_bad_catalog_is_told(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    r.state.bad_title                 = true;
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/0100AB1200010000?platform=switch", NULL, &response), LANTERN_OK);
    /* A title without a name is refused by the sink, and that fails the callback: a 500 */
    CHECK(r.state.entry_status == LANTERN_ERROR_USAGE);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);

    r.state.bad_title     = false;
    r.state.titles_status = LANTERN_ERROR_STORAGE;
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/0100AB1200010000?platform=switch", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);

    CHECK_STATUS(lantern_title_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_section_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

/* The `since` of a changes document: what follows `"since":"` up to the next quote */
static bool since_of(const lantern_server_response* response, char* out, size_t size)
{
    const lantern_str body = lantern_server_response_body(response);
    const char* at         = body.data == NULL ? NULL : strstr(body.data, "\"since\":\"");
    if (at == NULL)
        return false;
    at += 9;
    const char* end = strchr(at, '"');
    if (end == NULL || (size_t)(end - at) >= size)
        return false;
    memcpy(out, at, (size_t)(end - at));
    out[end - at] = '\0';
    return true;
}

static void the_journal_is_served(void)
{
    rig r;
    REQUIRE(rig_open_with(&r, true, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"changes\":1"));
    lantern_server_response_free(response);

    /* Without a token: nothing changed, and where the journal stands now */
    REQUIRE_STATUS(ask(&r, BASE "/v1/changes", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"added\":[]"));
    char since[512];
    REQUIRE(since_of(response, since, sizeof(since)));
    lantern_server_response_free(response);

    /* From the token (at 5, the journal's position): the app added, the id removed, the platform given */
    char target[640];
    snprintf(target, sizeof(target), BASE "/v1/changes?since=%s&platform=switch", since);
    REQUIRE_STATUS(ask(&r, target, NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"a_frostline\""));
    CHECK(body_has(response, "\"a_thawed\""));
    CHECK(r.state.last_after == 5);
    CHECK(strcmp(r.state.last_platform, "switch") == 0);
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/changes?since=not-a-token", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 400 || lantern_server_response_status(response) == 410);
    lantern_server_response_free(response);

    /* The titles' changes, their texts in the request's language */
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/changes", "fr", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    char title_since[512];
    REQUIRE(since_of(response, title_since, sizeof(title_since)));
    lantern_server_response_free(response);
    snprintf(target, sizeof(target), BASE "/v1/titles/changes?since=%s", title_since);
    REQUIRE_STATUS(ask(&r, target, "fr", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"Contes de Frostline\""));
    CHECK(body_has(response, "0100AB12000FFFFF"));
    CHECK(strcmp(r.state.last_languages, "fr") == 0);
    lantern_server_response_free(response);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void a_library_without_a_journal_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"changes\":0"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/changes", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    /* Titles are there, their journal is not: any token is too old */
    REQUIRE_STATUS(ask(&r, BASE "/v1/titles/changes?since=anything", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 410);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_failing_journal_is_told(void)
{
    rig r;
    REQUIRE(rig_open_with(&r, true, true));
    lantern_server_response* response = NULL;
    r.state.bad_journal               = true; /* an epoch must not be empty */
    REQUIRE_STATUS(ask(&r, BASE "/v1/changes", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);
    CHECK_STATUS(lantern_journal_position_set(NULL, "e", 1, 0), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_app_changes_sink_added(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_app_changes_sink_removed(NULL, "a"), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_title_changes_sink_added(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_title_changes_sink_removed(NULL, "switch", "t"), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_title_changes_sink_more(NULL, 1), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

const test_case catalog_tests[] = {
    { "catalog: titles and sections of a library of callbacks", titles_are_served },
    { "catalog: an image by its name", an_image_is_served_by_its_name },
    { "catalog: a library without them offers none", a_library_without_them_offers_none },
    { "catalog: a bad title or a failing callback is told", a_failing_or_bad_catalog_is_told },
    { "journal: changes and title changes of a library of callbacks", the_journal_is_served },
    { "journal: a library without one offers none", a_library_without_a_journal_offers_none },
    { "journal: a failing journal is told", a_failing_journal_is_told },
};
const size_t catalog_test_count = sizeof(catalog_tests) / sizeof(catalog_tests[0]);
