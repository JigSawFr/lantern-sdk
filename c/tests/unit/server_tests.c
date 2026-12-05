/* The server through the C API (lantern_server_*): the handshake, the apps and
 * their files over a library of callbacks, ranges, HEAD, errors, what a
 * misuse says, and that nothing leaks or is released twice. No socket: each
 * request is handed to lantern_server_handle() as an HTTP server would.
 * Every name and game here is made up (Frostline Tales). */
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define PACKAGE "0123456789abcdef"
#define PACKAGE_SIZE 16
static const char package_bytes[PACKAGE_SIZE + 1] = PACKAGE;
#define BASE "/api/lantern"

/* What the test library counts and may be told to do */
typedef struct library_state
{
    int platforms_calls;
    int apps_calls;
    int file_calls;
    int library_released;
    int reader_released;
    char last_platform[32];
    lantern_status apps_status; /* what apps() answers when it is not OK */
    lantern_status read_status; /* what the file's reader answers when it is not OK */
    bool bad_entry; /* apps() gives an app the library refuses */
    lantern_status entry_status;
} library_state;

static lantern_status platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)error;
    library_state* state = user;
    ++state->platforms_calls;
    lantern_status status = lantern_platform_sink_add(sink, "switch");
    if (status == LANTERN_OK)
        status = lantern_platform_sink_add(sink, "android");
    return status;
}

static lantern_status apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    library_state* state = user;
    ++state->apps_calls;
    size_t size = filter->platform.size < sizeof(state->last_platform) - 1 ? filter->platform.size
                                                                           : sizeof(state->last_platform) - 1;
    memcpy(state->last_platform, filter->platform.data, size);
    state->last_platform[size] = '\0';
    if (state->apps_status != LANTERN_OK)
    {
        lantern_error_set(error, state->apps_status, "the library is down");
        return state->apps_status;
    }
    lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
    entry.id                = "a_frostline";
    entry.platform          = "switch";
    entry.title_id          = "0100AB1200010000";
    entry.app_id            = "0100AB1200010000";
    entry.type              = "base";
    entry.version_name      = "1.0.0";
    entry.name              = "Frostline Tales";
    entry.size              = PACKAGE_SIZE;
    entry.format            = "nsp";
    lantern_sha256((const uint8_t*)PACKAGE, PACKAGE_SIZE, entry.sha256);
    entry.added           = "2026-10-10T12:00:00Z";
    entry.file_name       = state->bad_entry ? "../etc/passwd" : "f_frostline";
    lantern_status status = lantern_app_sink_add(sink, &entry);
    state->entry_status   = status;
    return status;
}

static lantern_status read_package(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    library_state* state = user;
    if (state->read_status != LANTERN_OK)
    {
        lantern_error_set(error, state->read_status, "the drive is gone");
        return state->read_status;
    }
    size_t take = 0;
    if (offset < PACKAGE_SIZE)
    {
        take = size < PACKAGE_SIZE - (size_t)offset ? size : PACKAGE_SIZE - (size_t)offset;
        memcpy(out, &package_bytes[offset], take);
    }
    *read = take;
    return LANTERN_OK;
}

static void release_reader(void* user)
{
    ++((library_state*)user)->reader_released;
}

static lantern_status file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    library_state* state = user;
    ++state->file_calls;
    if (!STR_EQ(name, "f_frostline"))
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = PACKAGE_SIZE;
    lantern_sha256((const uint8_t*)PACKAGE, PACKAGE_SIZE, info.sha256);
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = state;
    reader.read                          = read_package;
    reader.release                       = release_reader;
    return lantern_file_sink_set(sink, &info, &reader);
}

static void release_library(void* user)
{
    ++((library_state*)user)->library_released;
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

/* Everything a server is made of */
typedef struct rig
{
    counting_allocator counter;
    lantern_allocator allocator;
    library_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} rig;

static lantern_server_options default_options(void)
{
    static const char* const origins[] = { "https://app.example.org" };
    lantern_server_options options     = LANTERN_INIT(lantern_server_options);
    options.uid                        = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                       = "Frostline shelf";
    options.base                       = BASE;
    options.cors_origins               = origins;
    options.cors_origin_count          = 1;
    return options;
}

static bool rig_open_with(rig* r, const lantern_server_options* given)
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
    callbacks.platforms                       = platforms;
    callbacks.apps                            = apps;
    callbacks.file                            = file;
    callbacks.release                         = release_library;
    const lantern_server_options options      = *given;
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

static bool rig_open(rig* r)
{
    const lantern_server_options options = default_options();
    return rig_open_with(r, &options);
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

#define MAX_REQUEST_HEADERS 4

/* One request, its answer in `*out` */
static lantern_status ask(const rig* r, const char* method, const char* target,
    const char* const headers[][2], size_t header_count, lantern_server_response** out)
{
    lantern_header given[MAX_REQUEST_HEADERS];
    for (size_t i = 0; i < header_count && i < MAX_REQUEST_HEADERS; ++i)
    {
        given[i].name.data  = headers[i][0];
        given[i].name.size  = strlen(headers[i][0]);
        given[i].value.data = headers[i][1];
        given[i].value.size = strlen(headers[i][1]);
    }
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method.data            = method;
    request.method.size            = strlen(method);
    request.target.data            = target;
    request.target.size            = strlen(target);
    request.headers                = given;
    request.header_count           = header_count;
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
    return strstr(body.data, part) != NULL;
}

static bool same_name(lantern_str header, const char* name)
{
    if (strlen(name) != header.size)
        return false;
    for (size_t i = 0; i < header.size; ++i)
        if (tolower((unsigned char)header.data[i]) != tolower((unsigned char)name[i]))
            return false;
    return true;
}

static bool has_header(const lantern_server_response* response, const char* name, const char* value)
{
    for (size_t i = 0; i < lantern_server_response_header_count(response); ++i)
    {
        const lantern_header header = lantern_server_response_header(response, i);
        if (same_name(header.name, name) && (value == NULL || STR_EQ(header.value, value)))
            return true;
    }
    return false;
}

static void the_handshake(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"uid\":\"3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f\""));
    CHECK(body_has(response, "\"name\":\"Frostline shelf\""));
    CHECK(body_has(response, "\"platforms\":[\"android\",\"switch\"]")
        || body_has(response, "\"platforms\":[\"switch\",\"android\"]"));
    CHECK(body_has(response, "\"library\":1"));
    CHECK(has_header(response, "Content-Type", NULL));
    CHECK(has_header(response, "Content-Length", NULL));
    CHECK(!lantern_server_response_file(response, NULL));
    CHECK(STR_EQ(lantern_server_base(r.server), BASE));
    lantern_server_response_free(response);
    /* The same, at <base>/v1 */
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void the_apps_of_a_library(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps?platform=switch", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"id\":\"a_frostline\""));
    CHECK(body_has(response, "\"name\":\"Frostline Tales\""));
    /* The file is a path of the server, built from the name the library gave */
    CHECK(body_has(response, "\"file\":\"" BASE "/v1/files/f_frostline\""));
    CHECK(r.state.apps_calls >= 1);
    CHECK(strcmp(r.state.last_platform, "switch") == 0);
    CHECK(r.state.entry_status == LANTERN_OK);
    lantern_server_response_free(response);

    /* Another platform is the server's to filter out: the library may ignore it */
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps?platform=android", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(!body_has(response, "a_frostline"));
    lantern_server_response_free(response);
    rig_close(&r);
}

static void read_all(lantern_server_response* response, char* out, size_t room, size_t* total)
{
    uint64_t length = 0;
    REQUIRE(lantern_server_response_file(response, &length));
    REQUIRE(length <= room);
    *total = 0;
    /* Three bytes at a time: a reader is asked piece by piece */
    while (*total < length)
    {
        size_t got          = 0;
        lantern_error error = LANTERN_INIT(lantern_error);
        REQUIRE_CALL(
            lantern_server_response_read_file(response, *total, (uint8_t*)out + *total, 3, &got, &error),
            LANTERN_OK, &error);
        REQUIRE(got > 0);
        *total += got;
    }
    /* Past the end: nothing */
    size_t got          = 7;
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK_CALL(lantern_server_response_read_file(response, length, (uint8_t*)out, 3, &got, &error),
        LANTERN_OK, &error);
    CHECK(got == 0);
}

static void a_file_whole_and_in_ranges(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    lantern_server_response* response = NULL;
    char bytes[64];
    size_t total = 0;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/files/f_frostline", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(has_header(response, "Accept-Ranges", "bytes"));
    CHECK(has_header(response, "Content-Length", "16"));
    CHECK(has_header(response, "Repr-Digest", NULL));
    read_all(response, bytes, sizeof(bytes), &total);
    CHECK(total == PACKAGE_SIZE && memcmp(bytes, PACKAGE, PACKAGE_SIZE) == 0);
    CHECK(r.state.reader_released == 0); /* the file is the answer's until it is freed */
    lantern_server_response_free(response);
    CHECK(r.state.reader_released == 1);

    const char* const range[][2] = { { "Range", "bytes=2-5" } };
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/files/f_frostline", range, 1, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 206);
    CHECK(has_header(response, "Content-Range", "bytes 2-5/16"));
    read_all(response, bytes, sizeof(bytes), &total);
    CHECK(total == 4 && memcmp(bytes, "2345", 4) == 0);
    lantern_server_response_free(response);

    const char* const beyond[][2] = { { "Range", "bytes=40-50" } };
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/files/f_frostline", beyond, 1, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 416);
    CHECK(has_header(response, "Content-Range", "bytes */16"));
    lantern_server_response_free(response);

    /* HEAD: the headers of the answer to GET, and no bytes */
    REQUIRE_STATUS(ask(&r, "HEAD", BASE "/v1/files/f_frostline", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(has_header(response, "Content-Length", "16"));
    CHECK(!lantern_server_response_file(response, NULL));
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/files/f_nothing", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    CHECK(body_has(response, "\"code\":\"not_found\""));
    CHECK(has_header(response, "Content-Type", "application/problem+json"));
    lantern_server_response_free(response);
    CHECK(r.state.file_calls >= 5);
    rig_close(&r);
}

static void errors_are_problems(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/nothing-here", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    CHECK(body_has(response, "\"status\":404"));
    lantern_server_response_free(response);

    /* A target that is not a path, a bad escape: a 400 of the server's, not an error of the call */
    REQUIRE_STATUS(ask(&r, "GET", "not-a-path", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 400);
    CHECK(body_has(response, "\"code\":\"bad_request\""));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps?q=%zz", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 400);
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, "DELETE", BASE "/v1/apps", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 405);
    lantern_server_response_free(response);
    CHECK(strcmp(lantern_server_status_text(404), "Not Found") == 0);
    rig_close(&r);
}

static void a_page_of_the_origin_is_let_in(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    const char* const allowed[][2]    = { { "Origin", "https://app.example.org" } };
    const char* const stranger[][2]   = { { "Origin", "https://elsewhere.example.org" } };
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/platforms", allowed, 1, &response), LANTERN_OK);
    CHECK(has_header(response, "Access-Control-Allow-Origin", "https://app.example.org"));
    CHECK(!has_header(response, "Access-Control-Allow-Credentials", NULL));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/platforms", stranger, 1, &response), LANTERN_OK);
    CHECK(!has_header(response, "Access-Control-Allow-Origin", NULL));
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_failing_library_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    r.state.apps_status               = LANTERN_ERROR_STORAGE;
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    CHECK(body_has(response, "\"code\":\"internal\""));
    lantern_server_response_free(response);

    /* A reader that fails mid-answer: its status, and the detail it gave */
    r.state.apps_status = LANTERN_OK;
    r.state.read_status = LANTERN_ERROR_STORAGE;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/files/f_frostline", NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    uint8_t out[8];
    size_t got          = 0;
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK_STATUS(lantern_server_response_read_file(response, 0, out, sizeof(out), &got, &error),
        LANTERN_ERROR_STORAGE);
    CHECK(strcmp(error.detail, "the drive is gone") == 0);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_library_that_gives_a_bad_app_is_told(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    /* A file name is a path segment as it is written: nothing to escape */
    r.state.bad_entry                 = true;
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "GET", BASE "/v1/apps", NULL, 0, &response), LANTERN_OK);
    CHECK(r.state.entry_status == LANTERN_ERROR_USAGE);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);
    rig_close(&r);
}

static lantern_status never(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)sink;
    (void)error;
    return LANTERN_OK;
}

static void what_a_misuse_says(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    lantern_error error = LANTERN_INIT(lantern_error);

    /* Callbacks missing */
    lantern_library_callbacks missing = LANTERN_INIT(lantern_library_callbacks);
    missing.platforms                 = never;
    lantern_library* none             = NULL;
    CHECK_STATUS(lantern_library_create(&missing, &r.allocator, &none, &error), LANTERN_ERROR_USAGE);
    CHECK(none == NULL);
    CHECK_STATUS(lantern_library_create(NULL, &r.allocator, &none, &error), LANTERN_ERROR_USAGE);

    /* A server that is not one: no uid, a base that is not a path */
    lantern_server* server         = NULL;
    lantern_server_options options = default_options();
    options.uid                    = "not a uuid";
    CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    options      = default_options();
    options.base = "api";
    CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    options                   = default_options();
    options.cors_origins      = NULL;
    options.cors_origin_count = 1;
    CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    options = default_options();
    CHECK_STATUS(lantern_server_create(&options, NULL, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_ERROR_USAGE);

    /* A library hands out paths under one base: it serves one server */
    options      = default_options();
    options.base = "/elsewhere";
    CHECK_STATUS(lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    /* The same base: a second server of the same library is fine */
    options = default_options();
    CHECK_CALL(lantern_server_create(&options, r.library, r.random, r.clock, &r.allocator, &server, &error),
        LANTERN_OK, &error);
    lantern_server_free(server);

    /* The call itself */
    lantern_server_response* response = NULL;
    lantern_server_request request    = LANTERN_INIT(lantern_server_request);
    CHECK_STATUS(lantern_server_handle(r.server, &request, &response, &error), LANTERN_ERROR_USAGE);
    CHECK(response == NULL);
    CHECK_STATUS(lantern_server_handle(NULL, &request, &response, &error), LANTERN_ERROR_USAGE);
    CHECK(lantern_server_response_status(NULL) == 0);
    CHECK(lantern_server_response_header_count(NULL) == 0);
    CHECK(lantern_server_response_body(NULL).size == 0);
    CHECK(!lantern_server_response_file(NULL, NULL));
    lantern_server_response_free(NULL);
    lantern_server_free(NULL);
    lantern_library_free(NULL);
    rig_close(&r);
    CHECK(r.state.library_released == 1);
}

static void a_library_is_released_once(void)
{
    rig r;
    REQUIRE(rig_open(&r));
    CHECK(r.state.library_released == 0);
    rig_close(&r);
    CHECK(r.state.library_released == 1);
}

/* The handshake of a server whose name repeats itself: JSON that gzip makes smaller */
#define LONG_NAME                                                                                            \
    "Frostline shelf Frostline shelf Frostline shelf Frostline shelf Frostline shelf Frostline shelf "       \
    "Frostline shelf Frostline shelf Frostline shelf Frostline shelf Frostline shelf Frostline shelf"

static lantern_status ask_encoded(const rig* r, const char* accept, lantern_server_response** out)
{
    const char* const headers[][2] = { { "Accept-Encoding", accept } };
    return ask(
        r, "GET", "/.well-known/lantern", accept == NULL ? NULL : headers, accept == NULL ? 0 : 1, out);
}

static bool etag_ends_with(const lantern_server_response* response, const char* tail)
{
    for (size_t i = 0; i < lantern_server_response_header_count(response); ++i)
    {
        const lantern_header header = lantern_server_response_header(response, i);
        if (same_name(header.name, "ETag"))
        {
            const size_t length = strlen(tail);
            return header.value.size >= length
                && memcmp(header.value.data + header.value.size - length, tail, length) == 0;
        }
    }
    return false;
}

static void json_goes_out_as_gzip_when_asked(void)
{
    lantern_server_options options = default_options();
    options.name                   = LONG_NAME;
    rig r;
    REQUIRE(rig_open_with(&r, &options));

    lantern_server_response* plain = NULL;
    REQUIRE_STATUS(ask_encoded(&r, NULL, &plain), LANTERN_OK);
    CHECK(!has_header(plain, "Content-Encoding", NULL));
    CHECK(has_header(plain, "Vary", NULL));
    CHECK(!etag_ends_with(plain, "-gzip\""));
    const size_t plain_size = lantern_server_response_body(plain).size;
    CHECK(plain_size >= 256);

    lantern_server_response* packed = NULL;
    REQUIRE_STATUS(ask_encoded(&r, "br;q=0, gzip", &packed), LANTERN_OK);
    CHECK(lantern_server_response_status(packed) == 200);
    CHECK(has_header(packed, "Content-Encoding", "gzip"));
    CHECK(has_header(packed, "Content-Type", "application/json"));
    /* § 2.1: the answer varies with Accept-Encoding, and the validator is the coded one's (L-2.1-3) */
    bool varies = false;
    for (size_t i = 0; i < lantern_server_response_header_count(packed); ++i)
    {
        const lantern_header header = lantern_server_response_header(packed, i);
        if (same_name(header.name, "Vary") && strstr(header.value.data, "Accept-Encoding") != NULL)
            varies = true;
    }
    CHECK(varies);
    CHECK(etag_ends_with(packed, "-gzip\""));
    const lantern_str body = lantern_server_response_body(packed);
    CHECK(body.size > 18 && body.size < plain_size);
    const unsigned char* bytes = (const unsigned char*)body.data;
    CHECK(bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08); /* RFC 1952 header, deflate */
    CHECK(!body_has(packed, "Frostline"));
    lantern_server_response_free(packed);

    /* The coded validator answers 304 to itself */
    lantern_server_response* tagged = NULL;
    REQUIRE_STATUS(ask_encoded(&r, "gzip", &tagged), LANTERN_OK);
    char etag[96] = "";
    for (size_t i = 0; i < lantern_server_response_header_count(tagged); ++i)
    {
        const lantern_header header = lantern_server_response_header(tagged, i);
        if (same_name(header.name, "ETag") && header.value.size < sizeof(etag))
        {
            memcpy(etag, header.value.data, header.value.size);
            etag[header.value.size] = '\0';
        }
    }
    CHECK(etag[0] == '"');
    lantern_server_response_free(tagged);
    const char* const conditional[][2] = { { "Accept-Encoding", "gzip" }, { "If-None-Match", etag } };
    lantern_server_response* again     = NULL;
    REQUIRE_STATUS(ask(&r, "GET", "/.well-known/lantern", conditional, 2, &again), LANTERN_OK);
    CHECK(lantern_server_response_status(again) == 304);
    lantern_server_response_free(again);

    /* Without gzip in the client's list, or refused with q=0, nothing is coded */
    const char* const refusals[] = { "identity", "gzip;q=0", "deflate, compress" };
    for (size_t i = 0; i < sizeof(refusals) / sizeof(refusals[0]); ++i)
    {
        lantern_server_response* refused = NULL;
        REQUIRE_STATUS(ask_encoded(&r, refusals[i], &refused), LANTERN_OK);
        CHECK(!has_header(refused, "Content-Encoding", NULL));
        CHECK(lantern_server_response_body(refused).size == plain_size);
        lantern_server_response_free(refused);
    }
    lantern_server_response_free(plain);
    rig_close(&r);
}

static void json_stays_plain_below_the_minimum_or_when_switched_off(void)
{
    lantern_server_options options = default_options();
    options.name                   = LONG_NAME;
    options.compression_min        = 100000;
    rig r;
    REQUIRE(rig_open_with(&r, &options));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask_encoded(&r, "gzip", &response), LANTERN_OK);
    CHECK(!has_header(response, "Content-Encoding", NULL));
    CHECK(!etag_ends_with(response, "-gzip\""));
    lantern_server_response_free(response);
    rig_close(&r);

    options                = default_options();
    options.name           = LONG_NAME;
    options.no_compression = true;
    REQUIRE(rig_open_with(&r, &options));
    REQUIRE_STATUS(ask_encoded(&r, "gzip", &response), LANTERN_OK);
    CHECK(!has_header(response, "Content-Encoding", NULL));
    lantern_server_response_free(response);
    rig_close(&r);
}

const test_case server_tests[] = {
    { "server: the handshake", the_handshake },
    { "server: the apps of a library of callbacks", the_apps_of_a_library },
    { "server: a file whole, in a range, by HEAD, and unknown", a_file_whole_and_in_ranges },
    { "server: errors are problems", errors_are_problems },
    { "server: CORS for the allowed origin only", a_page_of_the_origin_is_let_in },
    { "server: a failing library is a 500, a failing reader its status", a_failing_library_is_a_500 },
    { "server: a bad app of the library is refused", a_library_that_gives_a_bad_app_is_told },
    { "server: what a misuse says", what_a_misuse_says },
    { "server: the library is released once", a_library_is_released_once },
    { "server: JSON goes out as gzip when asked", json_goes_out_as_gzip_when_asked },
    { "server: JSON stays plain below the minimum or switched off",
        json_stays_plain_below_the_minimum_or_when_switched_off },
};
const size_t server_test_count = sizeof(server_tests) / sizeof(server_tests[0]);
