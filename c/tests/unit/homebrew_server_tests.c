/* The homebrew (§ 8) of a library of callbacks, served through the C API (lantern_server_*): what a request
 * asks for reaches the library, what it gives is listed and read, what is not offered is not, and a bad entry
 * or a failing callback is told. Every name here is made up (Frostline). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"

typedef struct brew_state
{
    int calls;
    char last_languages[64];
    lantern_status entry_status;
    bool bad_entry;
    bool nine_mirrors;
    lantern_status failing;
    int released;
} brew_state;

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
    ++((brew_state*)user)->released;
}

/* A file's SHA-256 is made up: the byte `seed` repeated */
static void made_up_digest(uint8_t seed, uint8_t out[32])
{
    memset(out, seed, 32);
}

static void hex_digest(const uint8_t digest[32], char out[65])
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i)
    {
        out[2 * i]     = digits[digest[i] >> 4U];
        out[2 * i + 1] = digits[digest[i] & 15U];
    }
    out[64] = '\0';
}

/* Two entries: Frostline Tools, an archive with two files and a signature, a requirement and a loader it
 * needs; and Frostline Lamp, a single file (its manifest digest left to the server) for two architectures */
static lantern_status homebrew(
    void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error)
{
    brew_state* state = user;
    ++state->calls;
    size_t size = languages.size < sizeof(state->last_languages) - 1 ? languages.size
                                                                     : sizeof(state->last_languages) - 1;
    memcpy(state->last_languages, languages.data, size);
    state->last_languages[size] = '\0';
    if (state->failing != LANTERN_OK)
    {
        lantern_error_set(error, state->failing, "the shelf is down");
        return state->failing;
    }

    lantern_manifest_item files[2]
        = { { "/config/frostline/tools.ini", 15, { 0 } }, { "/switch/frostline/tools.nro", 700, { 0 } } };
    made_up_digest(0x11, files[0].sha256);
    made_up_digest(0x22, files[1].sha256);
    lantern_signature_entry signature = { NULL, "AAAA", "BBBB" };
    lantern_package_entry archive     = LANTERN_INIT(lantern_package_entry);
    archive.format                    = "zip";
    archive.file_name                 = "h_tools";
    archive.size                      = 900;
    made_up_digest(0x33, archive.sha256);
    archive.manifest           = files;
    archive.manifest_count     = 2;
    archive.signature          = &signature;
    archive.has_installed_size = true;
    archive.installed_size     = 715;

    const char* const genres[]           = { "education" };
    const lantern_requires_pair min[]    = { { "atmosphere", "\"1.7.0\"" } };
    const lantern_dependency_entry dep[] = { { "org.example.frostline-loader", 2 } };
    lantern_homebrew_entry tools         = LANTERN_INIT(lantern_homebrew_entry);
    tools.id                             = "org.example.frostline-tools";
    tools.platform                       = "switch";
    tools.kind                           = "tool";
    tools.name                           = state->bad_entry ? "" : "Frostline Tools";
    tools.author                         = "Mira";
    tools.genres                         = genres;
    tools.genre_count                    = 1;
    tools.version                        = "1.2.0";
    tools.build                          = 10200;
    tools.license                        = "MIT";
    tools.summary                        = "Notes by the fire.";
    tools.requires_text                  = "Atmosphere 1.7 or later";
    tools.requires_min                   = min;
    tools.requires_min_count             = 1;
    tools.requires_homebrew              = dep;
    tools.requires_homebrew_count        = 1;
    tools.updated                        = "2026-10-29T08:00:00Z";
    tools.package                        = &archive;
    tools.signature                      = &signature;
    state->entry_status                  = lantern_homebrew_sink_add(sink, &tools);
    if (state->entry_status != LANTERN_OK)
        return state->entry_status;

    const char* const arm[]    = { "aarch64" };
    const char* const intel[]  = { "x86_64" };
    lantern_package_entry lamp = LANTERN_INIT(lantern_package_entry);
    lamp.format                = "bin";
    lamp.file_name             = "h_lamp_arm";
    lamp.size                  = 300;
    made_up_digest(0x44, lamp.sha256);
    lamp.path                        = "/frostline/lamp";
    lamp.arch                        = arm;
    lamp.arch_count                  = 1;
    lantern_package_entry lamp_intel = lamp;
    lamp_intel.file_name             = "h_lamp_intel";
    made_up_digest(0x55, lamp_intel.sha256);
    lamp_intel.arch                     = intel;
    lantern_homebrew_entry lantern_lamp = LANTERN_INIT(lantern_homebrew_entry);
    lantern_lamp.id                     = "org.example.frostline-lamp";
    lantern_lamp.platform               = "switch";
    lantern_lamp.name                   = "Frostline Lamp";
    lantern_lamp.version                = "0.4.0";
    lantern_lamp.build                  = 400;
    lantern_lamp.updated                = "2026-10-30T08:00:00Z";
    lantern_lamp.package                = &lamp;
    lantern_lamp.packages               = &lamp_intel;
    lantern_lamp.package_count          = 1;
    /* Mirrors and an index for the first package, a mirror for the second (an array's entries have their own) */
    const char* const mirror[]       = { "https://mirror.example.org/h_lamp_arm" };
    const char* const nine[]         = { "https://m.example.org/1", "https://m.example.org/2",
                "https://m.example.org/3", "https://m.example.org/4", "https://m.example.org/5",
                "https://m.example.org/6", "https://m.example.org/7", "https://m.example.org/8",
                "https://m.example.org/9" };
    const char* const other_mirror[] = { "https://mirror.example.org/h_lamp_intel" };
    lantern_package_extra first      = { mirror, 1, true, 2048, { 0 } };
    made_up_digest(0x66, first.chunks_sha256);
    lantern_package_extra second = { other_mirror, 1, false, 0, { 0 } };
    if (state->nine_mirrors)
    {
        first.mirrors      = nine;
        first.mirror_count = 9;
    }
    lantern_lamp.package_extra  = &first;
    lantern_lamp.packages_extra = &second;
    return lantern_homebrew_sink_add(sink, &lantern_lamp);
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
    brew_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} rig;

static bool rig_open(rig* r, bool offered)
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
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = no_apps;
    callbacks.file                            = no_file;
    callbacks.release                         = release_state;
    if (offered)
        callbacks.homebrew = homebrew;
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

static void homebrew_is_listed_and_read(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"homebrew\":1"));
    lantern_server_response_free(response);

    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew", "fr-CA, en;q=0.5", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"org.example.frostline-tools\""));
    CHECK(body_has(response, "\"org.example.frostline-lamp\""));
    /* A kind left out is an app; the server names the file under its own base */
    CHECK(body_has(response, "\"kind\":\"app\""));
    CHECK(body_has(response, "\"file\":\"" BASE "/v1/files/h_tools\""));
    /* A listing has no manifest (§ 8.5) */
    CHECK(!body_has(response, "\"manifest\":["));
    CHECK(strcmp(r.state.last_languages, "fr-CA, en;q=0.5") == 0);
    CHECK(r.state.entry_status == LANTERN_OK);
    lantern_server_response_free(response);

    /* The entry on its own: its manifest, its signature, what it requires */
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew/org.example.frostline-tools", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"/config/frostline/tools.ini\""));
    CHECK(body_has(response, "\"/switch/frostline/tools.nro\""));
    CHECK(body_has(response, "\"alg\":\"ed25519\""));
    CHECK(body_has(response, "\"public_key\":\"AAAA\""));
    CHECK(body_has(response, "Atmosphere 1.7 or later"));
    CHECK(body_has(response, "\"atmosphere\":\"1.7.0\""));
    CHECK(body_has(response, "org.example.frostline-loader"));
    lantern_server_response_free(response);

    /* A single file: its manifest is itself, and its digest is worked out */
    uint8_t digest[32];
    made_up_digest(0x44, digest);
    char hex[65];
    hex_digest(digest, hex);
    char manifest[256];
    snprintf(
        manifest, sizeof(manifest), "[{\"path\":\"/frostline/lamp\",\"sha256\":\"%s\",\"size\":300}]", hex);
    uint8_t expected[32];
    lantern_sha256((const uint8_t*)manifest, strlen(manifest), expected);
    char expected_hex[65];
    hex_digest(expected, expected_hex);
    char needle[96];
    snprintf(needle, sizeof(needle), "\"manifest_sha256\":\"%s\"", expected_hex);
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew/org.example.frostline-lamp", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, needle));
    CHECK(body_has(response, "\"arch\":[\"x86_64\"]"));
    CHECK(body_has(response, "h_lamp_intel"));
    /* The second package's own mirror (§ 19.2) */
    CHECK(body_has(response, "\"https://mirror.example.org/h_lamp_intel\""));
    lantern_server_response_free(response);
    /* The first one: its mirror, and its index at the address of its SHA-256 */
    uint8_t arm_digest[32];
    made_up_digest(0x44, arm_digest);
    char arm_hex[65];
    hex_digest(arm_digest, arm_hex);
    char index_url[160];
    snprintf(index_url, sizeof(index_url), "\"url\":\"" BASE "/v1/chunks/sha256/%s\"", arm_hex);
    uint8_t index_digest[32];
    made_up_digest(0x66, index_digest);
    char index_hex[65];
    hex_digest(index_digest, index_hex);
    char index_sum[96];
    snprintf(index_sum, sizeof(index_sum), "\"sha256\":\"%s\"", index_hex);
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew/org.example.frostline-lamp", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"https://mirror.example.org/h_lamp_arm\""));
    CHECK(body_has(response, index_url));
    CHECK(body_has(response, "\"size\":2048"));
    CHECK(body_has(response, index_sum));
    lantern_server_response_free(response);

    /* The server filters: the kind, and an id it has not got */
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew?kind=tool", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "frostline-tools"));
    CHECK(!body_has(response, "frostline-lamp"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew/org.example.nothing-here", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void a_library_without_homebrew_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, false));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", NULL, &response), LANTERN_OK);
    CHECK(body_has(response, "\"homebrew\":0"));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
    CHECK(r.state.calls == 0);
}

static void a_bad_entry_or_a_failing_callback_is_told(void)
{
    rig r;
    REQUIRE(rig_open(&r, true));
    lantern_server_response* response = NULL;
    r.state.bad_entry                 = true; /* a name must not be empty */
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    CHECK(r.state.entry_status == LANTERN_ERROR_USAGE);
    lantern_server_response_free(response);
    r.state.bad_entry = false;
    /* Nine mirrors of a package are one too many (§ 19.2) */
    r.state.nine_mirrors = true;
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);
    r.state.nine_mirrors = false;
    r.state.failing   = LANTERN_ERROR_STORAGE;
    REQUIRE_STATUS(ask(&r, BASE "/v1/homebrew", NULL, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);

    CHECK_STATUS(lantern_homebrew_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

const test_case homebrew_server_tests[] = {
    { "homebrew: listed, read, filtered and signed", homebrew_is_listed_and_read },
    { "homebrew: a library without it offers none", a_library_without_homebrew_offers_none },
    { "homebrew: a bad entry or a failing callback is told", a_bad_entry_or_a_failing_callback_is_told },
};
const size_t homebrew_server_test_count = sizeof(homebrew_server_tests) / sizeof(homebrew_server_tests[0]);
