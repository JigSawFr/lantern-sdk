/* A library of callbacks written as a static library through the C API
 * (lantern_export_static_library): the files and their order, a second
 * export over the first, what is refused, and what a failing sink or library
 * says. The sink is memory; every name and game here is made up (Frostline
 * Tales). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define PACKAGE "0123456789abcdef"
#define PACKAGE_SIZE 16
#define UID "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"
#define MAX_FILES 16

typedef struct mem_file
{
    char path[160];
    char* bytes;
    size_t size;
} mem_file;

/* What the sink holds, and what it was asked */
typedef struct mem_sink
{
    mem_file files[MAX_FILES];
    size_t count;
    bool tree; /* a v1/ is there */
    int removed;
    int released;
    int began;
    lantern_status fail_begin; /* begin() answers it when it is not OK, from the nth call on */
    int fail_from;
    bool open;
    bool keep_last;
    char pending[160];
    char* pending_bytes;
    size_t pending_size;
} mem_sink;

static mem_file* find_file(mem_sink* sink, const char* path)
{
    for (size_t i = 0; i < sink->count; ++i)
    {
        if (strcmp(sink->files[i].path, path) == 0)
            return &sink->files[i];
    }
    return NULL;
}

static lantern_status sink_read_handshake(
    void* user, lantern_static_handshake_sink* out, lantern_error* error)
{
    (void)error;
    mem_file* file = find_file(user, "lantern.json");
    return file == NULL ? LANTERN_OK
                        : lantern_static_handshake_sink_set(out, (const uint8_t*)file->bytes, file->size);
}

static lantern_status sink_has_tree(void* user, bool* present, lantern_error* error)
{
    (void)error;
    *present = ((mem_sink*)user)->tree;
    return LANTERN_OK;
}

static lantern_status sink_remove_tree(void* user, lantern_error* error)
{
    (void)error;
    mem_sink* sink = user;
    size_t kept    = 0;
    for (size_t i = 0; i < sink->count; ++i)
    {
        if (strncmp(sink->files[i].path, "v1/", 3) == 0)
            free(sink->files[i].bytes);
        else
            sink->files[kept++] = sink->files[i];
    }
    sink->count = kept;
    sink->tree  = false;
    ++sink->removed;
    return LANTERN_OK;
}

static lantern_status sink_begin(void* user, lantern_str path, lantern_error* error)
{
    mem_sink* sink = user;
    ++sink->began;
    if (sink->fail_begin != LANTERN_OK && sink->began >= sink->fail_from)
    {
        lantern_error_set(error, sink->fail_begin, "the card is full");
        return sink->fail_begin;
    }
    if (sink->open || path.size >= sizeof(sink->pending))
        return LANTERN_ERROR_USAGE;
    memcpy(sink->pending, path.data, path.size);
    sink->pending[path.size] = '\0';
    sink->pending_bytes      = NULL;
    sink->pending_size       = 0;
    sink->open               = true;
    return LANTERN_OK;
}

static lantern_status sink_append(void* user, const uint8_t* bytes, size_t size, lantern_error* error)
{
    (void)error;
    mem_sink* sink = user;
    if (!sink->open)
        return LANTERN_ERROR_USAGE;
    char* larger = realloc(sink->pending_bytes, sink->pending_size + size + 1);
    if (larger == NULL)
        return LANTERN_ERROR_MEMORY;
    memcpy(larger + sink->pending_size, bytes, size);
    sink->pending_size += size;
    larger[sink->pending_size] = '\0';
    sink->pending_bytes        = larger;
    return LANTERN_OK;
}

static lantern_status sink_end(void* user, bool keep, lantern_error* error)
{
    (void)error;
    mem_sink* sink = user;
    if (!sink->open)
        return LANTERN_ERROR_USAGE;
    sink->open = false;
    if (!keep)
    {
        free(sink->pending_bytes);
        return LANTERN_OK;
    }
    mem_file* file = find_file(sink, sink->pending);
    if (file == NULL)
    {
        if (sink->count == MAX_FILES)
            return LANTERN_ERROR_MEMORY;
        file = &sink->files[sink->count++];
        memcpy(file->path, sink->pending, sizeof(file->path));
    }
    else
        free(file->bytes);
    file->bytes = sink->pending_bytes;
    file->size  = sink->pending_size;
    if (strncmp(file->path, "v1/", 3) == 0)
        sink->tree = true;
    return LANTERN_OK;
}

static void sink_release(void* user)
{
    ++((mem_sink*)user)->released;
}

static void sink_clear(mem_sink* sink)
{
    for (size_t i = 0; i < sink->count; ++i)
        free(sink->files[i].bytes);
    memset(sink, 0, sizeof(*sink));
}

static lantern_static_sink* make_sink(mem_sink* state)
{
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_sink_callbacks callbacks = LANTERN_INIT(lantern_static_sink_callbacks);
    callbacks.user                          = state;
    callbacks.read_handshake                = sink_read_handshake;
    callbacks.has_tree                      = sink_has_tree;
    callbacks.remove_tree                   = sink_remove_tree;
    callbacks.begin                         = sink_begin;
    callbacks.append                        = sink_append;
    callbacks.end                           = sink_end;
    callbacks.release                       = sink_release;
    lantern_static_sink* sink               = NULL;
    CHECK_CALL(lantern_static_sink_create(&callbacks, NULL, &sink, &error), LANTERN_OK, &error);
    return sink;
}

/* The library: one app, whose package may be made to lie */
typedef struct library_state
{
    bool lie_about_bytes; /* the reader gives other bytes than the SHA-256 says */
    bool no_file;
    bool with_families; /* the library offers titles and homebrew too */
    int released;
} library_state;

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
    (void)error;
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
    entry.added     = "2026-10-10T12:00:00Z";
    entry.file_name = "f_frostline";
    return lantern_app_sink_add(sink, &entry);
}

static lantern_status read_package(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const library_state* state = user;
    size_t take                = 0;
    if (offset < PACKAGE_SIZE)
    {
        take = size < PACKAGE_SIZE - (size_t)offset ? size : PACKAGE_SIZE - (size_t)offset;
        memcpy(out, &PACKAGE[offset], take);
        if (state->lie_about_bytes && take > 0)
            out[0] ^= 0xff;
    }
    *read = take;
    return LANTERN_OK;
}

static lantern_status library_file(
    void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    const library_state* state = user;
    if (state->no_file || !STR_EQ(name, "f_frostline"))
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = PACKAGE_SIZE;
    lantern_sha256((const uint8_t*)PACKAGE, PACKAGE_SIZE, info.sha256);
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = user;
    reader.read                          = read_package;
    return lantern_file_sink_set(sink, &info, &reader);
}

static lantern_status library_titles(
    void* user, lantern_str languages, lantern_title_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    const char* const genres[] = { "adventure" };
    lantern_title_entry title  = LANTERN_INIT(lantern_title_entry);
    title.platform             = "switch";
    title.title_id             = "0100AB1200010000";
    title.name                 = "Frostline Tales";
    title.release              = "2026-01-05";
    title.genres               = genres;
    title.genre_count          = 1;
    return lantern_title_sink_add(sink, &title);
}

static lantern_status library_homebrew(
    void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    lantern_package_entry file = LANTERN_INIT(lantern_package_entry);
    file.format                = "nro";
    file.file_name             = "f_frostline";
    file.size                  = PACKAGE_SIZE;
    lantern_sha256((const uint8_t*)PACKAGE, PACKAGE_SIZE, file.sha256);
    file.path                    = "frostline.nro";
    lantern_homebrew_entry entry = LANTERN_INIT(lantern_homebrew_entry);
    entry.id                     = "org.example.snowglobe";
    entry.platform               = "switch";
    entry.kind                   = "app";
    entry.name                   = "Snow Globe";
    entry.author                 = "Mira";
    entry.version                = "1.0.0";
    entry.build                  = 1;
    entry.updated                = "2026-10-29T08:00:00Z";
    entry.package                = &file;
    return lantern_homebrew_sink_add(sink, &entry);
}

static void library_release(void* user)
{
    ++((library_state*)user)->released;
}

static lantern_library* make_library(library_state* state)
{
    lantern_error error;
    lantern_error_init(&error);
    lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                      = state;
    callbacks.platforms                 = library_platforms;
    callbacks.apps                      = library_apps;
    callbacks.file                      = library_file;
    callbacks.release                   = library_release;
    if (state->with_families)
    {
        callbacks.titles   = library_titles;
        callbacks.homebrew = library_homebrew;
    }
    lantern_library* library = NULL;
    CHECK_CALL(lantern_library_create(&callbacks, NULL, &library, &error), LANTERN_OK, &error);
    return library;
}

static lantern_static_export_options options_at(const char* generated)
{
    lantern_static_export_options options = LANTERN_INIT(lantern_static_export_options);
    options.uid                           = UID;
    options.name                          = "Frostline shelf";
    options.generated                     = generated;
    return options;
}

static void a_library_is_written(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);

    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-04T10:00:00Z");
    lantern_static_export_summary* summary = NULL;
    REQUIRE_CALL(
        lantern_export_static_library(library, sink, &options, NULL, &summary, &error), LANTERN_OK, &error);
    CHECK(lantern_static_export_summary_documents(summary)
        == 4); /* lantern.json and the platform's pages: apps, titles, homebrew */
    CHECK(lantern_static_export_summary_files(summary) == 1);
    CHECK(lantern_static_export_summary_indexes(summary) == 0);
    CHECK(lantern_static_export_summary_platform_count(summary) == 1);
    CHECK(STR_EQ(lantern_static_export_summary_platform_at(summary, 0), "switch"));
    CHECK(lantern_static_export_summary_platform_at(summary, 1).size == 0);
    lantern_static_export_summary_free(summary);

    /* The package at its SHA-256, as it is, and lantern.json, written last */
    char hex[65];
    uint8_t digest[32];
    lantern_sha256((const uint8_t*)PACKAGE, PACKAGE_SIZE, digest);
    lantern_digest_to_hex(digest, hex);
    char path[160];
    snprintf(path, sizeof(path), "v1/blobs/sha256/%s", hex);
    const mem_file* blob = find_file(&held, path);
    REQUIRE(blob != NULL);
    CHECK(blob->size == PACKAGE_SIZE && memcmp(blob->bytes, PACKAGE, PACKAGE_SIZE) == 0);
    const mem_file* handshake = find_file(&held, "lantern.json");
    REQUIRE(handshake != NULL);
    CHECK(strstr(handshake->bytes, "\"static\"") != NULL);
    CHECK(strstr(handshake->bytes, "2026-12-04T10:00:00Z") != NULL);
    CHECK(held.count == 5); /* the package, three pages, lantern.json */
    CHECK(strcmp(held.files[held.count - 1].path, "lantern.json") == 0);

    /* The page of the apps names the app, its file the blob; a library
     * without titles or homebrew writes empty pages */
    const mem_file* page = find_file(&held, "v1/apps/switch/pages/1.json");
    REQUIRE(page != NULL);
    CHECK(strstr(page->bytes, "Frostline Tales") != NULL);
    CHECK(strstr(page->bytes, hex) != NULL);
    CHECK(strstr(find_file(&held, "v1/titles/switch/pages/1.json")->bytes, "\"titles\":[]") != NULL);

    /* A second export over the first: v1/ goes and is written again */
    options = options_at("2026-12-04T11:00:00Z");
    REQUIRE_CALL(
        lantern_export_static_library(library, sink, &options, NULL, &summary, &error), LANTERN_OK, &error);
    lantern_static_export_summary_free(summary);
    CHECK(held.removed == 1);
    CHECK(held.count == 5);
    CHECK(strstr(find_file(&held, "lantern.json")->bytes, "2026-12-04T11:00:00Z") != NULL);

    lantern_static_sink_free(sink);
    lantern_library_free(library);
    CHECK(held.released == 1);
    CHECK(state.released == 1);
    sink_clear(&held);
}

/* A library with titles and homebrew: their pages and one document for each entry, the package at its blob */
static void titles_and_homebrew_are_written(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    state.with_families       = true;
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);

    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-05T10:00:00Z");
    lantern_static_export_summary* summary = NULL;
    REQUIRE_CALL(
        lantern_export_static_library(library, sink, &options, NULL, &summary, &error), LANTERN_OK, &error);
    /* lantern.json, three pages, and a document for the title and for the homebrew */
    CHECK(lantern_static_export_summary_documents(summary) == 6);
    lantern_static_export_summary_free(summary);

    const mem_file* titles = find_file(&held, "v1/titles/switch/pages/1.json");
    REQUIRE(titles != NULL);
    CHECK(strstr(titles->bytes, "Frostline Tales") != NULL);
    CHECK(strstr(titles->bytes, "\"titles\":[]") == NULL);
    const mem_file* title = find_file(&held, "v1/titles/switch/0100AB1200010000.json");
    REQUIRE(title != NULL);
    CHECK(strstr(title->bytes, "adventure") != NULL);

    const mem_file* brews = find_file(&held, "v1/homebrew/switch/pages/1.json");
    REQUIRE(brews != NULL);
    CHECK(strstr(brews->bytes, "org.example.snowglobe") != NULL);
    CHECK(strstr(brews->bytes, "\"items\":[]") == NULL);
    const mem_file* brew = find_file(&held, "v1/homebrew/switch/org.example.snowglobe.json");
    REQUIRE(brew != NULL);
    CHECK(strstr(brew->bytes, "Snow Globe") != NULL);

    /* The handshake says the families are there */
    const mem_file* handshake = find_file(&held, "lantern.json");
    REQUIRE(handshake != NULL);
    CHECK(strstr(handshake->bytes, "\"titles\"") != NULL);
    CHECK(strstr(handshake->bytes, "\"homebrew\"") != NULL);

    lantern_static_sink_free(sink);
    lantern_library_free(library);
    sink_clear(&held);
}

static void what_is_not_written_over(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-04T10:00:00Z");
    lantern_static_export_summary* summary = NULL;

    /* A v1/ no earlier export wrote: nothing is written beside it */
    held.tree = true;
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK(summary == NULL);
    CHECK(held.count == 0 && held.removed == 0);
    held.tree = false;

    /* A lantern.json of a newer schema (§ 3.2) is never written over */
    const char newer[] = "{\"schema\":99,\"static\":{\"generated\":\"2030-01-01T00:00:00Z\"}}";
    mem_file* file     = &held.files[held.count++];
    snprintf(file->path, sizeof(file->path), "lantern.json");
    file->bytes = malloc(sizeof(newer));
    REQUIRE(file->bytes != NULL);
    memcpy(file->bytes, newer, sizeof(newer));
    file->size = sizeof(newer) - 1;
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_UNSUPPORTED, &error);
    CHECK(held.count == 1 && strcmp(held.files[0].bytes, newer) == 0);

    lantern_static_sink_free(sink);
    lantern_library_free(library);
    sink_clear(&held);
}

static void what_the_library_says_is_checked(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-04T10:00:00Z");
    lantern_static_export_summary* summary = NULL;

    /* A package the library does not have: nothing is written */
    state.no_file = true;
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK(summary == NULL && held.count == 0 && held.began == 0);
    state.no_file = false;

    /* A package that is not the file of its SHA-256 is never left in the library */
    state.lie_about_bytes = true;
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_INTEGRITY, &error);
    CHECK(summary == NULL);
    CHECK(find_file(&held, "lantern.json") == NULL);
    for (size_t i = 0; i < held.count; ++i)
        CHECK(strncmp(held.files[i].path, "v1/blobs/", 9) != 0);
    CHECK(!held.open);

    lantern_static_sink_free(sink);
    lantern_library_free(library);
    sink_clear(&held);
}

static void a_failing_sink_is_told(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    held.fail_begin           = LANTERN_ERROR_STORAGE;
    held.fail_from            = 1;
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-04T10:00:00Z");
    lantern_static_export_summary* summary = NULL;
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_STORAGE, &error);
    CHECK(summary == NULL);
    CHECK(strstr(error.detail, "the card is full") != NULL);
    CHECK(find_file(&held, "lantern.json") == NULL);
    lantern_static_sink_free(sink);
    lantern_library_free(library);
    sink_clear(&held);
}

static void what_a_misuse_says(void)
{
    mem_sink held;
    library_state state;
    memset(&held, 0, sizeof(held));
    memset(&state, 0, sizeof(state));
    lantern_static_sink* sink = make_sink(&held);
    lantern_library* library  = make_library(&state);
    REQUIRE(sink != NULL && library != NULL);
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_export_options options  = options_at("2026-12-04T10:00:00Z");
    lantern_static_export_summary* summary = NULL;

    CHECK_CALL(lantern_export_static_library(NULL, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK_CALL(lantern_export_static_library(library, NULL, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK_CALL(lantern_export_static_library(library, sink, NULL, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, NULL, &error),
        LANTERN_ERROR_USAGE, &error);
    options.platform_count = 1; /* and no platforms */
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    options.platform_count = 0;
    options.page_size      = 5000; /* beyond § 21.2 */
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    options.page_size = 0;
    options.uid       = "not a uuid";
    CHECK_CALL(lantern_export_static_library(library, sink, &options, NULL, &summary, &error),
        LANTERN_ERROR_USAGE, &error);
    CHECK(held.count == 0);

    /* Another platform than the library has: none written, and a platform to write is the library's */
    options                = options_at("2026-12-04T10:00:00Z");
    const char* only[]     = { "switch" };
    options.platforms      = only;
    options.platform_count = 1;
    REQUIRE_CALL(
        lantern_export_static_library(library, sink, &options, NULL, &summary, &error), LANTERN_OK, &error);
    CHECK(lantern_static_export_summary_platform_count(summary) == 1);
    lantern_static_export_summary_free(summary);

    /* A sink without a function it needs */
    lantern_static_sink_callbacks callbacks = LANTERN_INIT(lantern_static_sink_callbacks);
    lantern_static_sink* none               = NULL;
    CHECK_CALL(lantern_static_sink_create(&callbacks, NULL, &none, &error), LANTERN_ERROR_USAGE, &error);
    CHECK(none == NULL);
    CHECK_CALL(lantern_static_sink_create(NULL, NULL, &none, &error), LANTERN_ERROR_USAGE, &error);
    CHECK(lantern_static_export_summary_documents(NULL) == 0);
    CHECK(lantern_static_export_summary_files(NULL) == 0);
    CHECK(lantern_static_export_summary_indexes(NULL) == 0);
    CHECK(lantern_static_export_summary_platform_count(NULL) == 0);
    CHECK(lantern_static_export_summary_platform_at(NULL, 0).size == 0);
    CHECK_STATUS(lantern_static_handshake_sink_set(NULL, NULL, 0), LANTERN_ERROR_USAGE);
    lantern_static_export_summary_free(NULL);
    lantern_static_sink_free(NULL);

    lantern_static_sink_free(sink);
    lantern_library_free(library);
    sink_clear(&held);
}

const test_case static_export_tests[] = {
    { "static export: a library is written, and again over itself", a_library_is_written },
    { "static export: titles and homebrew are written", titles_and_homebrew_are_written },
    { "static export: what is never written over", what_is_not_written_over },
    { "static export: what the library says is checked", what_the_library_says_is_checked },
    { "static export: a failing sink is told", a_failing_sink_is_told },
    { "static export: what a misuse says", what_a_misuse_says },
};
const size_t static_export_test_count = sizeof(static_export_tests) / sizeof(static_export_tests[0]);
