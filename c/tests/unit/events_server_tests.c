/* Events (§ 18) of a library of callbacks, served through the C API (lantern_server_*): the stream the app's
 * HTTP server steps, the long poll it holds, the observer the library is given, the shutdown, and what is
 * refused. Every name here is made up (Frostline). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"

typedef struct shelf
{
    lantern_library_observer* observer;
    int told; /* the calls of `observe` */
    int told_null; /* those that gave NULL */
    int released;
} shelf;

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

static void observed(void* user, lantern_library_observer* observer)
{
    shelf* s = user;
    ++s->told;
    if (observer == NULL)
        ++s->told_null;
    s->observer = observer;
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
    shelf shelf;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
    lantern_status made; /* what lantern_server_create() said */
} rig;

static bool rig_open_with(rig* r, bool events, bool observes, uint32_t heartbeat)
{
    memset(r, 0, sizeof(*r));
    r->allocator                              = counting_allocator_make(&r->counter);
    lantern_error error                       = LANTERN_INIT(lantern_error);
    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                            = &r->shelf;
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    if (observes)
        callbacks.observe = observed;
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.events                 = events;
    options.heartbeat              = heartbeat;
    if (!CHECK_CALL(
            lantern_random_create(&random_callbacks, &r->allocator, &r->random, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_clock_create(&clock_callbacks, &r->allocator, &r->clock, &error), LANTERN_OK, &error)
        || !CHECK_CALL(
            lantern_library_create(&callbacks, &r->allocator, &r->library, &error), LANTERN_OK, &error))
        return false;
    r->made
        = lantern_server_create(&options, r->library, r->random, r->clock, &r->allocator, &r->server, &error);
    return r->made == LANTERN_OK || (heartbeat != 0 && heartbeat < 5);
}

static bool rig_open(rig* r, bool events)
{
    return rig_open_with(r, events, true, 0);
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
    const rig* r, const char* target, bool resumed, uint64_t waited_ms, lantern_server_response** out)
{
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method.data            = "GET";
    request.method.size            = 3;
    request.target.data            = target;
    request.target.size            = strlen(target);
    request.scheme.data            = "https";
    request.scheme.size            = 5;
    request.remote.data            = "127.0.0.1";
    request.remote.size            = 9;
    request.resumed                = resumed;
    request.waited_ms              = waited_ms;
    lantern_error error            = LANTERN_INIT(lantern_error);
    return lantern_server_handle(r->server, &request, out, &error);
}

static bool body_has(const lantern_server_response* response, const char* part)
{
    const lantern_str body = lantern_server_response_body(response);
    return body.data != NULL && strstr(body.data, part) != NULL;
}

static bool has(lantern_str text, const char* part)
{
    if (text.data == NULL)
        return false;
    const size_t length = strlen(part);
    for (size_t i = 0; i + length <= text.size; ++i)
        if (memcmp(text.data + i, part, length) == 0)
            return true;
    return false;
}

static lantern_library_change change_of(const char* family, const char* platform, const char* title_id)
{
    lantern_library_change change = LANTERN_INIT(lantern_library_change);
    change.family                 = (lantern_str) { family, strlen(family) };
    change.platform               = (lantern_str) { platform, strlen(platform) };
    change.title_id               = (lantern_str) { title_id, strlen(title_id) };
    return change;
}

/* The id of the first event of a step's text ("id: <id>\n"), in `out` */
static bool id_of(lantern_str text, char* out, size_t size)
{
    for (size_t i = 0; i + 4 < text.size; ++i)
    {
        if (memcmp(text.data + i, "id: ", 4) != 0 || (i != 0 && text.data[i - 1] != '\n'))
            continue;
        size_t end = i + 4;
        while (end < text.size && text.data[end] != '\n')
            ++end;
        if (end - i - 4 >= size)
            return false;
        memcpy(out, text.data + i + 4, end - i - 4);
        out[end - i - 4] = '\0';
        return true;
    }
    return false;
}

/* ------------------------------------------------------------------ Tests */

static void the_library_is_given_its_observer_and_gives_it_back(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    CHECK(r.shelf.told == 1);
    CHECK(r.shelf.observer != NULL);
    lantern_server_free(r.server);
    r.server = NULL;
    CHECK(r.shelf.told == 2);
    CHECK(r.shelf.told_null == 1);
    CHECK(r.shelf.observer == NULL);
    rig_close(&r);
}

static void a_library_that_is_not_watched_is_not_asked(void)
{
    rig r;
    REQUIRE(rig_open(&r, false));
    CHECK(r.shelf.told == 0);
    rig_close(&r);
}

static void a_stream_says_ready_then_what_the_library_changes(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", false, 0, &response), LANTERN_OK);
    CHECK(body_has(response, "\"events\":1"));
    CHECK(body_has(response, "\"heartbeat\":15"));
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/events", false, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    REQUIRE(lantern_server_response_is_stream(response));
    uint32_t hold_ms = 0;
    CHECK(!lantern_server_response_hold(response, &hold_ms, NULL));

    lantern_str said    = { NULL, 0 };
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK(lantern_server_response_step(response, 0, &said, &error));
    CHECK(has(said, "retry:"));
    CHECK(has(said, "event: ready"));
    CHECK(!has(said, "event: library"));

    /* Nothing yet: nothing said, the stream goes on */
    CHECK(lantern_server_response_step(response, 20, &said, &error));
    CHECK(said.size == 0);

    /* The mark moves with each event; the library tells, by its observer */
    const uint64_t mark                = lantern_server_event_mark(r.server);
    const lantern_library_change cheat = change_of("cheats", "switch", "0100AB1200010000");
    lantern_library_observer_changed(r.shelf.observer, &cheat, 1);
    CHECK(lantern_server_event_mark(r.server) != mark);
    CHECK(lantern_server_response_step(response, 40, &said, &error));
    CHECK(has(said, "event: library"));
    CHECK(has(said, "\"schema\":1"));

    /* The app that has no observer to keep tells the server itself */
    const lantern_library_change title = change_of("titles", "switch", "0100AB1200010000");
    lantern_server_library_changed(r.server, &title, 1);
    CHECK(lantern_server_response_step(response, 60, &said, &error));
    CHECK(has(said, "event: library"));

    /* Silence for a heartbeat: a comment keeps the stream alive */
    CHECK(lantern_server_response_step(response, 60 + 16000, &said, &error));
    CHECK(said.size > 0);
    CHECK(has(said, ":"));
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_long_poll_is_held_until_an_event_then_asked_again(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* stream = NULL;
    REQUIRE_STATUS(ask(&r, BASE "/v1/events", false, 0, &stream), LANTERN_OK);
    lantern_str said = { NULL, 0 };
    CHECK(lantern_server_response_step(stream, 0, &said, NULL));
    char id[128];
    REQUIRE(id_of(said, id, sizeof(id)));
    lantern_server_response_free(stream);

    char target[256];
    snprintf(target, sizeof(target), BASE "/v1/changes?since=%s&wait=5", id);
    lantern_server_response* held = NULL;
    REQUIRE_STATUS(ask(&r, target, false, 0, &held), LANTERN_OK);
    uint32_t ms   = 0;
    uint64_t mark = 0;
    REQUIRE(lantern_server_response_hold(held, &ms, &mark));
    CHECK(ms > 0 && ms <= 5000);
    CHECK(mark == lantern_server_event_mark(r.server));
    lantern_server_response_free(held);

    const lantern_library_change cheat = change_of("cheats", "switch", "0100AB1200010000");
    lantern_library_observer_changed(r.shelf.observer, &cheat, 1);
    CHECK(lantern_server_event_mark(r.server) != mark);

    REQUIRE_STATUS(ask(&r, target, true, 120, &held), LANTERN_OK);
    CHECK(!lantern_server_response_hold(held, &ms, &mark));
    CHECK(lantern_server_response_status(held) == 200);
    CHECK(body_has(held, "library"));
    lantern_server_response_free(held);
    rig_close(&r);
}

static void the_shutdown_ends_every_stream_and_answers_the_held(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* stream = NULL;
    REQUIRE_STATUS(ask(&r, BASE "/v1/events", false, 0, &stream), LANTERN_OK);
    lantern_str said = { NULL, 0 };
    CHECK(lantern_server_response_step(stream, 0, &said, NULL));
    char id[128];
    REQUIRE(id_of(said, id, sizeof(id)));
    char target[256];
    snprintf(target, sizeof(target), BASE "/v1/changes?since=%s&wait=5", id);
    lantern_server_response* held = NULL;
    REQUIRE_STATUS(ask(&r, target, false, 0, &held), LANTERN_OK);
    uint32_t ms   = 0;
    uint64_t mark = 0;
    REQUIRE(lantern_server_response_hold(held, &ms, &mark));
    lantern_server_response_free(held);

    lantern_server_shutdown(r.server);
    CHECK(lantern_server_event_mark(r.server) != mark);
    CHECK(!lantern_server_response_step(stream, 20, &said, NULL));
    CHECK(has(said, "event: shutdown"));
    lantern_server_response_free(stream);

    /* The held request is answered now, and a later stream begins with the shutdown */
    REQUIRE_STATUS(ask(&r, target, true, 10, &held), LANTERN_OK);
    CHECK(!lantern_server_response_hold(held, &ms, &mark));
    lantern_server_response_free(held);
    REQUIRE_STATUS(ask(&r, BASE "/v1/events", false, 0, &stream), LANTERN_OK);
    CHECK(!lantern_server_response_step(stream, 0, &said, NULL));
    CHECK(has(said, "event: shutdown"));
    lantern_server_response_free(stream);
    rig_close(&r);
}

static void without_the_option_there_are_no_events(void)
{
    rig r;
    REQUIRE(rig_open(&r, false));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", false, 0, &response), LANTERN_OK);
    CHECK(!body_has(response, "\"events\":1"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/events", false, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    CHECK(!lantern_server_response_is_stream(response));
    lantern_str said    = { (const char*)1, 1 };
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK(!lantern_server_response_step(response, 0, &said, &error));
    CHECK(said.size == 0);
    CHECK(error.status == LANTERN_ERROR_USAGE);
    lantern_server_response_free(response);

    /* Nothing is recorded, nothing is asked of the library by the server */
    const uint64_t mark                = lantern_server_event_mark(r.server);
    const lantern_library_change cheat = change_of("cheats", "switch", "0100AB1200010000");
    lantern_server_library_changed(r.server, &cheat, 1);
    CHECK(lantern_server_event_mark(r.server) == mark);
    rig_close(&r);
}

static void the_options_are_checked_and_the_calls_are_safe_with_nothing(void)
{
    rig r;
    REQUIRE(rig_open_with(&r, true, true, 4)); /* a heartbeat is 5 to 60 seconds */
    CHECK(r.made == LANTERN_ERROR_USAGE);
    CHECK(r.server == NULL);
    CHECK(r.shelf.told == 0);
    lantern_server_free(r.server);
    lantern_library_free(r.library);
    lantern_clock_free(r.clock);
    lantern_random_free(r.random);

    lantern_library_observer_changed(NULL, NULL, 0);
    lantern_server_library_changed(NULL, NULL, 0);
    lantern_server_shutdown(NULL);
    CHECK(lantern_server_event_mark(NULL) == 0);
    CHECK(!lantern_server_response_hold(NULL, NULL, NULL));
    CHECK(!lantern_server_response_is_stream(NULL));
    CHECK(!lantern_server_response_step(NULL, 0, NULL, NULL));
}

const test_case events_server_tests[] = {
    { "events: the library is given its observer, and gives it back",
        the_library_is_given_its_observer_and_gives_it_back },
    { "events: a library that is not watched is not asked", a_library_that_is_not_watched_is_not_asked },
    { "events: a stream says ready, then what the library changes",
        a_stream_says_ready_then_what_the_library_changes },
    { "events: a long poll is held until an event, then asked again",
        a_long_poll_is_held_until_an_event_then_asked_again },
    { "events: the shutdown ends every stream and answers the held",
        the_shutdown_ends_every_stream_and_answers_the_held },
    { "events: without the option there are none", without_the_option_there_are_no_events },
    { "events: the options are checked, the calls are safe with nothing",
        the_options_are_checked_and_the_calls_are_safe_with_nothing },
};
const size_t events_server_test_count = sizeof(events_server_tests) / sizeof(events_server_tests[0]);
