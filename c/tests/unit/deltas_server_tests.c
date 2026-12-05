/* Differential updates (§ 22), mirrors (§ 19.2) and peers (§ 19.3) of a library of callbacks, served through
 * the C API (lantern_server_*): a chunk index is cut from a file read by pieces, its route is served for a
 * file that carries `chunks`, a mirror is listed, and what breaks the rules is told. Every name here is made
 * up (Frostline). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define PACKAGE_SIZE 300000u

/* A file of pseudo-random bytes, which the chunker cuts where its hash says */
typedef struct blob
{
    uint8_t* bytes;
    size_t size;
    size_t piece; /* the most bytes a read gives: 0, no limit */
    int reads;
} blob;

static void blob_fill(blob* b, size_t size, uint32_t seed)
{
    b->bytes = malloc(size);
    b->size  = size;
    for (size_t i = 0; i < size; ++i)
    {
        seed        = seed * 1664525u + 1013904223u;
        b->bytes[i] = (uint8_t)(seed >> 24U);
    }
}

static lantern_status blob_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    blob* b = user;
    ++b->reads;
    *read = 0;
    if (offset >= b->size)
        return LANTERN_OK;
    size_t take = size;
    if (b->piece != 0 && take > b->piece)
        take = b->piece;
    if (take > b->size - offset)
        take = b->size - (size_t)offset;
    memcpy(out, b->bytes + offset, take);
    *read = take;
    return LANTERN_OK;
}

static lantern_status failing_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)user;
    (void)offset;
    (void)out;
    (void)size;
    (void)read;
    lantern_error_set(error, LANTERN_ERROR_STORAGE, "the card is gone");
    return LANTERN_ERROR_STORAGE;
}

static lantern_file_reader_callbacks reader_of(
    blob* b, lantern_status (*read)(void*, uint64_t, uint8_t*, size_t, size_t*, lantern_error*))
{
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = b;
    reader.read                          = read;
    return reader;
}

static void hex_digest(const uint8_t digest[32], char out[65])
{
    lantern_digest_to_hex(digest, out);
}

/* ---------------------------------------------------------------- The index */

static void a_chunk_index_is_cut_by_pieces(void)
{
    blob whole = { 0 };
    blob_fill(&whole, 3u << 20U, 7);
    lantern_error error                  = LANTERN_INIT(lantern_error);
    lantern_file_reader_callbacks reader = reader_of(&whole, blob_read);
    lantern_string* made                 = NULL;
    REQUIRE_CALL(
        lantern_chunk_index_cut(&reader, whole.size, 65536, NULL, &made, &error), LANTERN_OK, &error);
    const lantern_str index = lantern_string_view(made);
    CHECK(index.size > 0);

    /* The reader's pieces change nothing: the same bytes whatever it gives at a time */
    blob small            = whole;
    small.piece           = 1000;
    reader                = reader_of(&small, blob_read);
    lantern_string* again = NULL;
    REQUIRE_CALL(
        lantern_chunk_index_cut(&reader, small.size, 65536, NULL, &again, &error), LANTERN_OK, &error);
    const lantern_str second = lantern_string_view(again);
    CHECK(second.size == index.size && memcmp(second.data, index.data, index.size) == 0);
    CHECK(small.reads > whole.reads);

    /* A client reads it: the file's size and SHA-256, the chunker, and chunks that add up to the file */
    uint8_t file_sha[32];
    lantern_sha256(whole.bytes, whole.size, file_sha);
    lantern_chunk_index* read = NULL;
    REQUIRE_CALL(
        lantern_read_chunk_index(index.data, index.size, NULL, file_sha, whole.size, NULL, &read, &error),
        LANTERN_OK, &error);
    CHECK(lantern_chunk_index_size(read) == whole.size);
    CHECK(lantern_chunk_index_chunker_size(read) == 65536);
    uint64_t offset = 0;
    for (size_t i = 0; i < lantern_chunk_index_count(read); ++i)
    {
        uint32_t length = 0;
        uint8_t digest[32];
        REQUIRE(lantern_chunk_index_at(read, i, &length, digest));
        /* Every chunk is of 16384 to 262144 bytes, but the last one, which ends the file */
        CHECK(length <= 262144);
        CHECK(length >= 16384 || offset + length == whole.size);
        uint8_t expected[32];
        lantern_sha256(whole.bytes + offset, length, expected);
        CHECK(memcmp(digest, expected, 32) == 0);
        offset += length;
    }
    CHECK(offset == whole.size);
    CHECK(lantern_chunk_index_count(read) > 10);
    lantern_chunk_index_free(read);

    /* The chunker is chosen when none is given */
    lantern_string* chosen = NULL;
    reader                 = reader_of(&whole, blob_read);
    REQUIRE_CALL(lantern_chunk_index_cut(&reader, whole.size, 0, NULL, &chosen, &error), LANTERN_OK, &error);
    CHECK(strstr(lantern_string_view(chosen).data, "\"alg\":\"lantern-cdc-1\"") != NULL);
    lantern_string_free(chosen);
    lantern_string_free(again);
    lantern_string_free(made);
    free(whole.bytes);
}

static void a_bad_cut_is_told(void)
{
    blob b = { 0 };
    blob_fill(&b, 100000, 3);
    lantern_file_reader_callbacks reader = reader_of(&b, blob_read);
    lantern_string* out                  = (lantern_string*)(uintptr_t)1;
    CHECK_STATUS(lantern_chunk_index_cut(&reader, b.size, 1000, NULL, &out, NULL), LANTERN_ERROR_USAGE);
    CHECK(out == NULL);
    CHECK_STATUS(lantern_chunk_index_cut(&reader, b.size, 65537, NULL, &out, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_chunk_index_cut(&reader, 0, 0, NULL, &out, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_chunk_index_cut(NULL, b.size, 0, NULL, &out, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_chunk_index_cut(&reader, b.size, 0, NULL, NULL, NULL), LANTERN_ERROR_USAGE);

    /* A file shorter than its size, and a reader that fails */
    lantern_error error = LANTERN_INIT(lantern_error);
    CHECK_STATUS(lantern_chunk_index_cut(&reader, b.size + 10, 0, NULL, &out, &error), LANTERN_ERROR_STORAGE);
    CHECK(out == NULL);
    reader = reader_of(&b, failing_read);
    CHECK_STATUS(lantern_chunk_index_cut(&reader, b.size, 0, NULL, &out, &error), LANTERN_ERROR_STORAGE);
    CHECK(strstr(error.detail, "the card is gone") != NULL);
    CHECK(out == NULL);
    free(b.bytes);
}

/* ---------------------------------------------------------------- The server */

typedef struct shelf
{
    blob package;
    lantern_string* index;
    uint8_t sha256[32];
    uint8_t index_sha256[32];
    int index_asked;
    size_t mirrors; /* how many the app lists */
    bool null_mirror;
    int released;
} shelf;

static lantern_status one_platform(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_platform_sink_add(sink, "switch");
}

static lantern_status one_app(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)filter;
    (void)error;
    shelf* s = user;
    static const char* const set[]
        = { "https://mirror.example.org/pack", "http://192.168.1.20/pack", "https://a.example.org/p",
              "https://b.example.org/p", "https://c.example.org/p", "https://d.example.org/p",
              "https://e.example.org/p", "https://f.example.org/p", "https://g.example.org/p", NULL };
    const char* mirrors[9];
    for (size_t i = 0; i < 9; ++i)
        mirrors[i] = set[i];
    if (s->null_mirror)
        mirrors[0] = NULL;
    lantern_app_entry app = LANTERN_INIT(lantern_app_entry);
    app.id                = "a_frostline";
    app.platform          = "switch";
    app.title_id          = "0100AB1200010000";
    app.app_id            = "0100AB1200010800";
    app.type              = "update";
    app.version_code      = 65536;
    app.version_name      = "1.1.0";
    app.name              = "Frostline Drift";
    app.size              = s->package.size;
    app.format            = "nsp";
    memcpy(app.sha256, s->sha256, 32);
    app.added        = "2026-10-11T12:00:00Z";
    app.file_name    = "f_frostline";
    app.mirrors      = mirrors;
    app.mirror_count = s->mirrors;
    app.has_chunks   = true;
    app.chunks_size  = lantern_string_view(s->index).size;
    memcpy(app.chunks_sha256, s->index_sha256, 32);
    return lantern_app_sink_add(sink, &app);
}

static lantern_status package_file(
    void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    shelf* s = user;
    if (name.size != 11 || memcmp(name.data, "f_frostline", 11) != 0)
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = s->package.size;
    memcpy(info.sha256, s->sha256, 32);
    lantern_file_reader_callbacks reader = reader_of(&s->package, blob_read);
    return lantern_file_sink_set(sink, &info, &reader);
}

static lantern_status index_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const lantern_str index = lantern_string_view(((const shelf*)user)->index);
    *read                   = 0;
    if (offset < index.size)
    {
        *read = size < index.size - offset ? size : (size_t)(index.size - offset);
        memcpy(out, index.data + offset, *read);
    }
    return LANTERN_OK;
}

static lantern_status chunk_index(
    void* user, const uint8_t sha256[32], lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    shelf* s = user;
    ++s->index_asked;
    if (memcmp(sha256, s->sha256, 32) != 0)
        return LANTERN_OK;
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = lantern_string_view(s->index).size;
    memcpy(info.sha256, s->index_sha256, 32);
    info.content_type                    = "application/json";
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = s;
    reader.read                          = index_read;
    return lantern_file_sink_set(sink, &info, &reader);
}

static void release_shelf(void* user)
{
    ++((shelf*)user)->released;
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
} rig;

static bool rig_open(rig* r, bool deltas, bool peers, bool indexed)
{
    memset(r, 0, sizeof(*r));
    r->allocator = counting_allocator_make(&r->counter);
    blob_fill(&r->shelf.package, PACKAGE_SIZE, 11);
    r->shelf.mirrors = 2;
    lantern_sha256(r->shelf.package.bytes, PACKAGE_SIZE, r->shelf.sha256);
    lantern_error error                  = LANTERN_INIT(lantern_error);
    lantern_file_reader_callbacks reader = reader_of(&r->shelf.package, blob_read);
    if (!CHECK_CALL(lantern_chunk_index_cut(&reader, PACKAGE_SIZE, 0, NULL, &r->shelf.index, &error),
            LANTERN_OK, &error))
        return false;
    const lantern_str index = lantern_string_view(r->shelf.index);
    lantern_sha256((const uint8_t*)index.data, index.size, r->shelf.index_sha256);

    lantern_random_callbacks random_callbacks = LANTERN_INIT(lantern_random_callbacks);
    random_callbacks.fill                     = fill_random;
    lantern_clock_callbacks clock_callbacks   = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds              = fixed_time;
    lantern_library_callbacks callbacks       = LANTERN_INIT(lantern_library_callbacks);
    callbacks.user                            = &r->shelf;
    callbacks.platforms                       = one_platform;
    callbacks.apps                            = one_app;
    callbacks.file                            = package_file;
    callbacks.release                         = release_shelf;
    if (indexed)
        callbacks.chunk_index = chunk_index;
    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.base                   = BASE;
    options.deltas                 = deltas;
    options.grant_seed             = peers ? seed : NULL;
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
    lantern_string_free(r->shelf.index);
    free(r->shelf.package.bytes);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

static lantern_status ask(const rig* r, const char* target, lantern_server_response** out)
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
    lantern_error error            = LANTERN_INIT(lantern_error);
    return lantern_server_handle(r->server, &request, out, &error);
}

static bool body_has(const lantern_server_response* response, const char* part)
{
    const lantern_str body = lantern_server_response_body(response);
    return body.data != NULL && strstr(body.data, part) != NULL;
}

static void chunks_and_mirrors_are_listed_and_the_index_is_served(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, true, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", &response), LANTERN_OK);
    CHECK(body_has(response, "\"deltas\":1"));
    CHECK(body_has(response, "\"peers\":1"));
    CHECK(body_has(response, "\"peers\":{"));
    lantern_server_response_free(response);

    /* The app names its index by the file's SHA-256, and its mirrors */
    char file_hex[65];
    hex_digest(r.shelf.sha256, file_hex);
    char index_hex[65];
    hex_digest(r.shelf.index_sha256, index_hex);
    char needle[256];
    REQUIRE_STATUS(ask(&r, BASE "/v1/apps?platform=switch", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    snprintf(needle, sizeof(needle), "\"url\":\"" BASE "/v1/chunks/sha256/%s\"", file_hex);
    CHECK(body_has(response, needle));
    snprintf(needle, sizeof(needle), "\"sha256\":\"%s\"", index_hex);
    CHECK(body_has(response, needle));
    CHECK(body_has(response, "{\"url\":\"https://mirror.example.org/pack\"}"));
    CHECK(body_has(response, "{\"url\":\"http://192.168.1.20/pack\"}"));
    CHECK(!body_has(response, "a.example.org"));
    lantern_server_response_free(response);

    /* The index itself: the bytes the library gave, long-lived (the same for good) */
    snprintf(needle, sizeof(needle), BASE "/v1/chunks/sha256/%s?platform=switch", file_hex);
    REQUIRE_STATUS(ask(&r, needle, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    const lantern_str index = lantern_string_view(r.shelf.index);
    uint64_t length         = 0;
    REQUIRE(lantern_server_response_file(response, &length));
    CHECK(length == index.size);
    uint8_t* bytes = malloc(index.size);
    size_t got     = 0;
    REQUIRE_STATUS(lantern_server_response_read_file(response, 0, bytes, index.size, &got, NULL), LANTERN_OK);
    CHECK(got == index.size && memcmp(bytes, index.data, index.size) == 0);
    free(bytes);
    bool immutable = false;
    for (size_t i = 0; i < lantern_server_response_header_count(response); ++i)
    {
        const lantern_header header = lantern_server_response_header(response, i);
        if (header.value.data != NULL && strstr(header.value.data, "immutable") != NULL)
            immutable = true;
    }
    CHECK(immutable);
    CHECK(r.shelf.index_asked == 1);
    lantern_server_response_free(response);

    /* A file the server has no index for is not found, and upper case is no hex of ours (§ 2.3) */
    REQUIRE_STATUS(ask(&r,
                       BASE "/v1/chunks/sha256/00000000000000000000000000000000000000000000000000000000"
                            "00000000",
                       &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    for (char* c = file_hex; *c != '\0'; ++c)
        *c = (*c >= 'a' && *c <= 'f') ? (char)(*c - 'a' + 'A') : *c;
    snprintf(needle, sizeof(needle), BASE "/v1/chunks/sha256/%s?platform=switch", file_hex);
    REQUIRE_STATUS(ask(&r, needle, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
    CHECK(r.shelf.released == 1);
}

static void without_the_options_neither_is_offered(void)
{
    rig r;
    REQUIRE(rig_open(&r, false, false, true));
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, "/.well-known/lantern", &response), LANTERN_OK);
    CHECK(body_has(response, "\"deltas\":0"));
    CHECK(body_has(response, "\"peers\":0"));
    CHECK(!body_has(response, "\"peers\":{"));
    lantern_server_response_free(response);

    char file_hex[65];
    hex_digest(r.shelf.sha256, file_hex);
    char target[256];
    snprintf(target, sizeof(target), BASE "/v1/chunks/sha256/%s?platform=switch", file_hex);
    REQUIRE_STATUS(ask(&r, target, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    CHECK(r.shelf.index_asked == 0);
    rig_close(&r);
}

static void a_library_without_a_chunk_index_has_none_to_serve(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, false, false));
    char file_hex[65];
    hex_digest(r.shelf.sha256, file_hex);
    char target[256];
    snprintf(target, sizeof(target), BASE "/v1/chunks/sha256/%s?platform=switch", file_hex);
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(&r, target, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void too_many_or_empty_mirrors_are_refused(void)
{
    rig r;
    REQUIRE(rig_open(&r, true, false, true));
    lantern_server_response* response = NULL;

    /* Eight at most (§ 19.2): nine break the entry, which is then no app and a 500 */
    r.shelf.mirrors = 8;
    REQUIRE_STATUS(ask(&r, BASE "/v1/apps?platform=switch", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "g.example.org") == false);
    CHECK(body_has(response, "f.example.org"));
    lantern_server_response_free(response);

    r.shelf.mirrors = 9;
    REQUIRE_STATUS(ask(&r, BASE "/v1/apps?platform=switch", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);

    /* A mirror that is NULL, and a list that is NULL */
    r.shelf.mirrors     = 2;
    r.shelf.null_mirror = true;
    REQUIRE_STATUS(ask(&r, BASE "/v1/apps?platform=switch", &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);

    lantern_app_entry app = LANTERN_INIT(lantern_app_entry);
    CHECK_STATUS(lantern_app_sink_add(NULL, &app), LANTERN_ERROR_USAGE);
    rig_close(&r);
}

const test_case deltas_server_tests[] = {
    { "deltas: an index is cut from a file read by pieces", a_chunk_index_is_cut_by_pieces },
    { "deltas: a bad cut is told", a_bad_cut_is_told },
    { "deltas: chunks and mirrors are listed, the index and peers are served",
        chunks_and_mirrors_are_listed_and_the_index_is_served },
    { "deltas: without the options neither is offered", without_the_options_neither_is_offered },
    { "deltas: a library without an index has none to serve",
        a_library_without_a_chunk_index_has_none_to_serve },
    { "deltas: too many or empty mirrors are refused", too_many_or_empty_mirrors_are_refused },
};
const size_t deltas_server_test_count = sizeof(deltas_server_tests) / sizeof(deltas_server_tests[0]);
