/* The server of the C API over a small fictional library, for a look and for
 * the conformance run:
 *
 *     lantern_c_demo_server [port] [--accounts] [--private] [--no-encrypted-saves]
 *     python3 spec/conformance/run.py http://127.0.0.1:PORT/ --origin https://app.example.org
 *
 * The same library written as a static library (SPEC.md § 21), as plain
 * files for a web host, a USB key or an SD card, with no server at all:
 *
 *     lantern_c_demo_server --export OUT [--page-size N]
 *     python3 spec/conformance/run.py --static OUT
 *
 * It serves Lantern Core (the handshake, the platforms, the apps with their
 * filters, sorts and pages, what a device is missing, and the files with
 * their ranges), as `lantern.h` offers it: anonymously, or with `--accounts`
 * with the tokens, the pairing, the invitations and the signed requests of
 * § 5 over the library's accounts in memory (mira, who holds every scope, and
 * her console's token, bound to a key made from a fixed phrase; noor, who
 * reads the library: the same as the C++ demo's), their requests for games
 * (§ 11) in memory and the administration API's decisions on them, and the
 * save backups (§ 9), with the encrypted ones, in memory (`--no-encrypted-saves`
 * keeps none encrypted: a 400, § 9.4), and the sync data (§ 20) in memory.
 * `--private` asks for a token on the library. The library is this
 * file's callbacks, and the HTTP server a few lines of POSIX sockets, one
 * thread per connection, which only read the request, give it to
 * lantern_server_handle() and send what it answers. Plain HTTP on 127.0.0.1;
 * it prints its URL and serves until it is stopped. No port, or 0: a free one.
 *
 * The games do not exist: the packages' bytes are made from their names, the
 * same each run, and are no real game's. */
#define _POSIX_C_SOURCE 200809L
/* macOS hides O_NOFOLLOW behind _POSIX_C_SOURCE alone */
#define _DARWIN_C_SOURCE

#include <lantern/lantern.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "folder_sink.h"

#define DEMO_UID "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f"
#define DEMO_BASE "/api/lantern"
/* The one origin whose pages may read the demo (SPEC.md § 2.5): the suite's --origin */
#define DEMO_ORIGIN "https://app.example.org"

/* ---------------------------------------------------------------- The library */

typedef struct demo_app
{
    const char* name;
    const char* platform;
    const char* title_id;
    const char* app_id;
    const char* type;
    uint64_t version_code;
    const char* version_name;
    const char* format;
    size_t size;
    const char* added;
    const char* requires_[2];
    size_t requires_count;
    lantern_app_include include;
    bool has_include;
} demo_app;

/* A package and its identity, made at start */
typedef struct demo_package
{
    uint8_t* bytes;
    char id[24]; /* a_ and 18 hex digits */
    char file_name[32]; /* f_ and 24 hex digits */
    uint8_t sha256[32];
    /* The chunk index of a large file (SPEC.md § 22.1), cut at start */
    lantern_string* index;
    uint8_t index_sha256[32];
    /* Where a second server of the same files serves it too (§ 19.2) */
    char mirror[128];
    const char* mirrors[1];
} demo_package;

static const char* const compression[]           = { "fs-compression" };
static const char* const compression_and_patch[] = { "fs-compression", "sigpatch" };

/* Switch games: a base, two updates and an add-on; a second game; a third;
 * variants of one game (SPEC.md § 6.1) and an android app */
// clang-format off
static const demo_app apps[] = {
    { "Lumen Drift", "switch", "0100AB1200010000", "0100AB1200010000", "base", 0, "1.0.0", "nsp", 5000,
        "2026-10-10T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Lumen Drift", "switch", "0100AB1200010000", "0100AB1200010800", "update", 65536, "1.1.0", "nsz", 200000,
        "2026-10-11T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Lumen Drift", "switch", "0100AB1200010000", "0100AB1200010800", "update", 131072, "1.2.0", "nsz", 260000,
        "2026-10-12T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Lumen Drift: Comet Pack", "switch", "0100AB1200010000", "0100AB1200011001", "dlc", 0, "", "nsp", 600,
        "2026-10-13T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Copper Moth", "switch", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.0.0", "xci", 4000,
        "2026-10-14T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Copper Moth", "switch", "0100CD3400020000", "0100CD3400020800", "update", 196608, "1.3.0", "nsp", 900,
        "2026-10-15T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    { "Quiet Tide", "switch", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsp", 0,
        "2026-10-16T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
    /* the same app_id and version_code in another format, one needing the firmware's compression layer */
    { "Quiet Tide", "switch", "0100EF5600030000", "0100EF5600030000", "base", 0, "1.0.0", "nsz", 0,
        "2026-10-16T12:00:00Z", { compression[0], NULL }, 1, { NULL, 0 }, false },
    /* and a package that includes the update it was built from */
    { "Copper Moth", "switch", "0100CD3400020000", "0100CD3400020000", "base", 0, "1.3.0", "xcz", 3000,
        "2026-10-17T12:00:00Z", { compression_and_patch[0], compression_and_patch[1] }, 2,
        { "0100CD3400020800", 196608 }, true },
    { "Lumen Drift", "android", "org.example.lumendrift", "org.example.lumendrift", "base", 12, "1.2.0", "apk",
        2048, "2026-10-20T12:00:00Z", { NULL, NULL }, 0, { NULL, 0 }, false },
};
// clang-format on
#define APP_COUNT (sizeof(apps) / sizeof(apps[0]))

static demo_package packages[APP_COUNT];

static void hex_of(const uint8_t digest[32], char out[65])
{
    lantern_digest_to_hex(digest, out);
}

/* `size` bytes: SHA-256 of "<label>:<counter>", end to end */
static bool make_blob(const char* label, size_t size, uint8_t* out)
{
    size_t filled = 0;
    for (unsigned long counter = 0; filled < size; ++counter)
    {
        char text[160];
        const int length = snprintf(text, sizeof(text), "%s:%lu", label, counter);
        if (length < 0 || (size_t)length >= sizeof(text))
            return false;
        uint8_t digest[32];
        lantern_sha256((const uint8_t*)text, (size_t)length, digest);
        const size_t take = size - filled < sizeof(digest) ? size - filled : sizeof(digest);
        memcpy(out + filled, digest, take);
        filled += take;
    }
    return true;
}

/* What identifies a package makes its id: the same call, the same app */
static void make_id(const demo_app* app, char out[24])
{
    char text[512];
    int length = snprintf(text, sizeof(text), "%s\x1f%s\x1f%llu\x1f%s\x1f", app->platform, app->app_id,
        (unsigned long long)app->version_code, app->format);
    for (size_t i = 0; length > 0 && i < app->requires_count; ++i)
        length += snprintf(text + length, sizeof(text) - (size_t)length, "%s\x1f", app->requires_[i]);
    uint8_t digest[32];
    char hex[65];
    lantern_sha256((const uint8_t*)text, (size_t)length, digest);
    hex_of(digest, hex);
    snprintf(out, 24, "a_%.18s", hex);
}

static bool make_packages(void)
{
    for (size_t i = 0; i < APP_COUNT; ++i)
    {
        const demo_app* app = &apps[i];
        char label[160];
        snprintf(label, sizeof(label), "%sv%llu%s", app->app_id, (unsigned long long)app->version_code,
            app->format);
        packages[i].bytes = malloc(app->size > 0 ? app->size : 1);
        if (packages[i].bytes == NULL || !make_blob(label, app->size, packages[i].bytes))
            return false;
        lantern_sha256(packages[i].bytes, app->size, packages[i].sha256);
        char hex[65];
        hex_of(packages[i].sha256, hex);
        snprintf(packages[i].file_name, sizeof(packages[i].file_name), "f_%.24s", hex);
        make_id(app, packages[i].id);
    }
    return true;
}

static lantern_status package_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error);

/* The files from 100000 bytes on get a chunk index, for differential updates; the first of the apps with a
 * mirror (the android one) is also served by a second server, whose port `mirror_port` says (0: none) */
#define CHUNKED_FROM 100000u
static bool make_indexes(unsigned mirror_port)
{
    for (size_t i = 0; i < APP_COUNT; ++i)
    {
        if (mirror_port != 0 && strcmp(apps[i].platform, "android") == 0)
        {
            char url[sizeof(packages[i].mirror)];
            snprintf(url, sizeof(url), "http://127.0.0.1:%u%s/v1/files/%s", mirror_port, DEMO_BASE,
                packages[i].file_name);
            memcpy(packages[i].mirror, url, sizeof(url));
            packages[i].mirrors[0] = packages[i].mirror;
        }
        if (apps[i].size < CHUNKED_FROM)
            continue;
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = (void*)(uintptr_t)i;
        reader.read                          = package_read;
        lantern_error error;
        lantern_error_init(&error);
        if (lantern_chunk_index_cut(&reader, apps[i].size, 0, NULL, &packages[i].index, &error) != LANTERN_OK)
            return false;
        const lantern_str index = lantern_string_view(packages[i].index);
        lantern_sha256((const uint8_t*)index.data, index.size, packages[i].index_sha256);
    }
    return true;
}

static lantern_status library_platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    lantern_status status = lantern_platform_sink_add(sink, "switch");
    if (status == LANTERN_OK)
        status = lantern_platform_sink_add(sink, "android");
    return status;
}

/* The entry of app `i`, for the listing and for the journal */
static void fill_app_entry(size_t i, lantern_app_entry* entry)
{
    const demo_app* app   = &apps[i];
    *entry                = LANTERN_INIT(lantern_app_entry);
    entry->id             = packages[i].id;
    entry->platform       = app->platform;
    entry->title_id       = app->title_id;
    entry->app_id         = app->app_id;
    entry->type           = app->type;
    entry->version_code   = app->version_code;
    entry->version_name   = app->version_name;
    entry->name           = app->name;
    entry->size           = app->size;
    entry->format         = app->format;
    entry->requires_      = app->requires_count > 0 ? app->requires_ : NULL;
    entry->requires_count = app->requires_count;
    entry->includes       = app->has_include ? &app->include : NULL;
    entry->include_count  = app->has_include ? 1 : 0;
    memcpy(entry->sha256, packages[i].sha256, sizeof(entry->sha256));
    entry->added        = app->added;
    entry->file_name    = packages[i].file_name;
    entry->mirrors      = packages[i].mirrors[0] != NULL ? packages[i].mirrors : NULL;
    entry->mirror_count = packages[i].mirrors[0] != NULL ? 1 : 0;
    if (packages[i].index != NULL)
    {
        entry->has_chunks  = true;
        entry->chunks_size = lantern_string_view(packages[i].index).size;
        memcpy(entry->chunks_sha256, packages[i].index_sha256, sizeof(entry->chunks_sha256));
    }
}

/* The server applies the filter itself: every app is given */
static lantern_status library_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)user;
    (void)filter;
    (void)error;
    for (size_t i = 0; i < APP_COUNT; ++i)
    {
        lantern_app_entry entry;
        fill_app_entry(i, &entry);
        const lantern_status status = lantern_app_sink_add(sink, &entry);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

/* A package, read from memory */
static lantern_status package_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const size_t index = (size_t)(uintptr_t)user;
    const uint64_t end = apps[index].size;
    if (offset >= end)
    {
        *read = 0;
        return LANTERN_OK;
    }
    size_t take = size;
    if ((uint64_t)take > end - offset)
        take = (size_t)(end - offset);
    memcpy(out, packages[index].bytes + offset, take);
    *read = take;
    return LANTERN_OK;
}

static lantern_status homebrew_file(lantern_file_sink* sink, lantern_str name);

static lantern_status library_file(
    void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    for (size_t i = 0; i < APP_COUNT; ++i)
    {
        if (strlen(packages[i].file_name) != name.size
            || memcmp(packages[i].file_name, name.data, name.size) != 0)
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = apps[i].size;
        memcpy(info.sha256, packages[i].sha256, sizeof(info.sha256));
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = (void*)(uintptr_t)i;
        reader.read                          = package_read;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return homebrew_file(sink, name); /* nothing under that name: a 404 */
}

/* A chunk index, read from memory */
static lantern_status index_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const lantern_str index = lantern_string_view((const lantern_string*)user);
    *read                   = 0;
    if (offset < index.size)
    {
        *read = size < index.size - offset ? size : (size_t)(index.size - offset);
        memcpy(out, index.data + offset, *read);
    }
    return LANTERN_OK;
}

static lantern_status homebrew_index(const uint8_t sha256[32], lantern_file_sink* sink);

/* The index of the file whose SHA-256 is `sha256`: nothing for a file without one */
static lantern_status library_chunk_index(
    void* user, const uint8_t sha256[32], lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    for (size_t i = 0; i < APP_COUNT; ++i)
    {
        if (packages[i].index == NULL || memcmp(packages[i].sha256, sha256, 32) != 0)
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = lantern_string_view(packages[i].index).size;
        memcpy(info.sha256, packages[i].index_sha256, sizeof(info.sha256));
        info.content_type                    = "application/json";
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = packages[i].index;
        reader.read                          = index_read;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return homebrew_index(sha256, sink);
}

/* ------------------------------------------- Homebrew */

/* Three homebrew, each one file: a signed game, an overlay that needs a loader, and a port whose data the
 * user brings. Their bytes are made as the apps' are. */
typedef struct demo_brew
{
    const char* id;
    const char* platform;
    const char* kind;
    const char* name;
    const char* author;
    const char* version;
    uint64_t build;
    const char* format;
    const char* path; /* where the file lands */
    size_t size;
    bool signed_;
    uint8_t bytes[512];
    uint8_t sha256[32];
    char file_name[40];
    /* Its chunk index (§ 22.1), when it has one, and a mirror of its bytes (§ 19.2) */
    lantern_string* index;
    uint8_t index_sha256[32];
    char mirror[128];
    const char* mirrors[1];
} demo_brew;

static demo_brew brews[] = {
    { "org.example.mothclock", "switch", "game", "Moth Clock", "Oren", "0.4.0", 400, "nro",
        "/switch/org.example.mothclock/org.example.mothclock.nro", 400, true, { 0 }, { 0 }, "", NULL, { 0 },
        "", { NULL } },
    { "org.example.glowmeter", "switch", "overlay", "Glow Meter", "Oren", "1.0.0", 100, "ovl",
        "/switch/.overlays/glowmeter.ovl", 256, false, { 0 }, { 0 }, "", NULL, { 0 }, "", { NULL } },
    { "org.example.tidewalk-port", "switch", "port", "Tidewalk Port", "Oren", "0.3.0", 300, "nro",
        "/switch/org.example.tidewalk-port/tidewalk.nro", 500, false, { 0 }, { 0 }, "", NULL, { 0 }, "",
        { NULL } },
};
#define BREW_COUNT (sizeof(brews) / sizeof(brews[0]))

static lantern_status brew_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error);

/* The first has a chunk index and the third a mirror, the one the apps have (`mirror_port` 0: none) */
static bool make_brews(unsigned mirror_port)
{
    for (size_t i = 0; i < BREW_COUNT; ++i)
    {
        demo_brew* brew = &brews[i];
        if (!make_blob(brew->id, brew->size, brew->bytes))
            return false;
        lantern_sha256(brew->bytes, brew->size, brew->sha256);
        char hex[65];
        hex_of(brew->sha256, hex);
        snprintf(brew->file_name, sizeof(brew->file_name), "h_%.24s", hex);
        if (i == 0)
        {
            lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
            reader.user                          = (void*)(uintptr_t)i;
            reader.read                          = brew_read;
            lantern_error error;
            lantern_error_init(&error);
            if (lantern_chunk_index_cut(&reader, brew->size, 0, NULL, &brew->index, &error) != LANTERN_OK)
                return false;
            const lantern_str index = lantern_string_view(brew->index);
            lantern_sha256((const uint8_t*)index.data, index.size, brew->index_sha256);
        }
        if (i == 2 && mirror_port != 0)
        {
            char url[sizeof(brew->mirror)];
            snprintf(url, sizeof(url), "http://127.0.0.1:%u%s/v1/files/%s", mirror_port, DEMO_BASE,
                brew->file_name);
            memcpy(brew->mirror, url, sizeof(url));
            brew->mirrors[0] = brew->mirror;
        }
    }
    return true;
}

static lantern_status brew_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const demo_brew* brew = &brews[(size_t)(uintptr_t)user];
    if (offset >= brew->size)
    {
        *read = 0;
        return LANTERN_OK;
    }
    size_t take = size;
    if ((uint64_t)take > brew->size - offset)
        take = (size_t)(brew->size - offset);
    memcpy(out, brew->bytes + offset, take);
    *read = take;
    return LANTERN_OK;
}

static lantern_status homebrew_index(const uint8_t sha256[32], lantern_file_sink* sink)
{
    for (size_t i = 0; i < BREW_COUNT; ++i)
    {
        if (brews[i].index == NULL || memcmp(brews[i].sha256, sha256, 32) != 0)
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = lantern_string_view(brews[i].index).size;
        memcpy(info.sha256, brews[i].index_sha256, sizeof(info.sha256));
        info.content_type                    = "application/json";
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = brews[i].index;
        reader.read                          = index_read;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return LANTERN_OK;
}

static lantern_status homebrew_file(lantern_file_sink* sink, lantern_str name)
{
    for (size_t i = 0; i < BREW_COUNT; ++i)
    {
        if (strlen(brews[i].file_name) != name.size || memcmp(brews[i].file_name, name.data, name.size) != 0)
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = brews[i].size;
        memcpy(info.sha256, brews[i].sha256, sizeof(info.sha256));
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = (void*)(uintptr_t)i;
        reader.read                          = brew_read;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return LANTERN_OK;
}

static void base64_of(const uint8_t* bytes, size_t size, char* out)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o                     = 0;
    for (size_t i = 0; i < size; i += 3)
    {
        const uint32_t chunk = ((uint32_t)bytes[i] << 16U)
            | (i + 1 < size ? (uint32_t)bytes[i + 1] << 8U : 0U) | (i + 2 < size ? bytes[i + 2] : 0U);
        out[o++] = alphabet[(chunk >> 18U) & 63U];
        out[o++] = alphabet[(chunk >> 12U) & 63U];
        out[o++] = i + 1 < size ? alphabet[(chunk >> 6U) & 63U] : '=';
        out[o++] = i + 2 < size ? alphabet[chunk & 63U] : '=';
    }
    out[o] = '\0';
}

/* The author's key, for the demo only: the SHA-256 of a phrase (the C++ demo's). Signs what § 8.4 defines. */
static bool sign_brew(
    const demo_brew* brew, const uint8_t manifest_sha256[32], char public_key[48], char value[96])
{
    static const char phrase[] = "Mira's fictional signing key";
    uint8_t seed[32];
    lantern_sha256((const uint8_t*)phrase, sizeof(phrase) - 1, seed);
    lantern_device_key* key = NULL;
    lantern_error error     = LANTERN_INIT(lantern_error);
    if (lantern_device_key_from_seed(seed, NULL, &key, &error) != LANTERN_OK)
        return false;
    char manifest_hex[65];
    char file_hex[65];
    hex_of(manifest_sha256, manifest_hex);
    hex_of(brew->sha256, file_hex);
    char message[512];
    const int length = snprintf(message, sizeof(message),
        "{\"build\":%llu,\"id\":\"%s\",\"manifest_sha256\":\"%s\",\"platform\":\"%s\","
        "\"purpose\":\"lantern-homebrew-1\",\"sha256\":\"%s\"}",
        (unsigned long long)brew->build, brew->id, manifest_hex, brew->platform, file_hex);
    uint8_t public_bytes[32];
    uint8_t signature[64];
    lantern_device_key_public_key(key, public_bytes);
    lantern_device_key_sign(key, (const uint8_t*)message, (size_t)length, signature);
    lantern_device_key_free(key);
    base64_of(public_bytes, sizeof(public_bytes), public_key);
    base64_of(signature, sizeof(signature), value);
    return true;
}

/* A file's manifest digest: § 8.2's canonical manifest, its one entry, as JSON in key order */
static void single_manifest_digest(const demo_brew* brew, uint8_t out[32])
{
    char hex[65];
    hex_of(brew->sha256, hex);
    char json[512];
    const int length = snprintf(json, sizeof(json), "[{\"path\":\"%s\",\"sha256\":\"%s\",\"size\":%llu}]",
        brew->path, hex, (unsigned long long)brew->size);
    lantern_sha256((const uint8_t*)json, (size_t)length, out);
}

/* The entries of the three, each as the server lists them (the manifests of single files are their file) */
static lantern_status library_homebrew(
    void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    for (size_t i = 0; i < BREW_COUNT; ++i)
    {
        const demo_brew* brew      = &brews[i];
        lantern_package_entry file = LANTERN_INIT(lantern_package_entry);
        file.format                = brew->format;
        file.file_name             = brew->file_name;
        file.size                  = brew->size;
        memcpy(file.sha256, brew->sha256, sizeof(file.sha256));
        file.path               = brew->path;
        file.has_installed_size = true;
        file.installed_size     = brew->size;
        uint8_t manifest[32];
        single_manifest_digest(brew, manifest);
        file.has_manifest_sha256 = true;
        memcpy(file.manifest_sha256, manifest, sizeof(manifest));
        char public_key[48];
        char value[96];
        lantern_signature_entry signature = { "ed25519", public_key, value };
        if (brew->signed_)
        {
            if (!sign_brew(brew, manifest, public_key, value))
                return LANTERN_ERROR_STORAGE;
            file.signature = &signature;
        }
        lantern_package_extra extra = { brew->mirrors[0] != NULL ? brew->mirrors : NULL,
            brew->mirrors[0] != NULL ? 1 : 0, brew->index != NULL, 0, { 0 } };
        if (brew->index != NULL)
        {
            extra.chunks_size = lantern_string_view(brew->index).size;
            memcpy(extra.chunks_sha256, brew->index_sha256, sizeof(extra.chunks_sha256));
        }
        lantern_homebrew_entry entry = LANTERN_INIT(lantern_homebrew_entry);
        entry.package_extra          = &extra;
        entry.id                     = brew->id;
        entry.platform               = brew->platform;
        entry.kind                   = brew->kind;
        entry.name                   = brew->name;
        entry.author                 = brew->author;
        entry.version                = brew->version;
        entry.build                  = brew->build;
        entry.updated                = "2026-10-29T08:00:00Z";
        entry.package                = &file;
        if (brew->signed_)
            entry.signature = &signature;
        const char* const puzzle[] = { "puzzle" };
        if (i == 0)
        {
            entry.genres      = puzzle;
            entry.genre_count = 1;
        }
        const lantern_dependency_entry loader = { "org.example.overlay-loader", 1 };
        if (i == 1)
        {
            entry.requires_text           = "An overlay loader";
            entry.requires_homebrew       = &loader;
            entry.requires_homebrew_count = 1;
        }
        lantern_port_entry port = { 0 };
        uint8_t pak[512];
        lantern_accepted_entry accepted  = { 0 };
        lantern_required_data_entry data = { 0 };
        if (i == 2)
        {
            if (!make_blob("tide.pak 1.0", sizeof(pak), pak))
                return LANTERN_ERROR_STORAGE;
            accepted.has_sha256 = true;
            lantern_sha256(pak, sizeof(pak), accepted.sha256);
            accepted.label           = "1.0";
            data.path                = "data/tide.pak";
            data.has_size            = true;
            data.size                = sizeof(pak);
            data.accept              = &accepted;
            data.accept_count        = 1;
            data.hint                = "tide.pak, in the folder where Tidewalk is installed.";
            port.original_name       = "Tidewalk";
            port.has_original_year   = true;
            port.original_year       = 1999;
            port.original_developer  = "Northwind Toys";
            port.engine_name         = "Shoreline";
            port.engine_version      = "0.3.0";
            port.data_root           = "/switch/tidewalk/";
            port.assets              = "user_owned";
            port.requires_data       = &data;
            port.requires_data_count = 1;
            entry.port               = &port;
            entry.license            = "GPL-2.0-or-later";
        }
        const lantern_status status = lantern_homebrew_sink_add(sink, &entry);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

/* ------------------------------------------- Titles, sections and media */

/* A 1 by 1 PNG: the demo's icons, which are no game's */
static const uint8_t pixel_png[67] = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00,
    0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01,
    0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
    0xAE, 0x42, 0x60, 0x82 };

/* The icon's name under <base>/v1/media/: the PNG's SHA-256 in hex, then .png */
static void icon_name(char out[70])
{
    uint8_t digest[32];
    char hex[65];
    lantern_sha256(pixel_png, sizeof(pixel_png), digest);
    hex_of(digest, hex);
    snprintf(out, 70, "%s.png", hex);
}

static lantern_status icon_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)user;
    (void)error;
    if (offset >= sizeof(pixel_png))
    {
        *read = 0;
        return LANTERN_OK;
    }
    size_t take = size;
    if (take > sizeof(pixel_png) - (size_t)offset)
        take = sizeof(pixel_png) - (size_t)offset;
    memcpy(out, pixel_png + offset, take);
    *read = take;
    return LANTERN_OK;
}

static lantern_status library_media(
    void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    char wanted[70];
    icon_name(wanted);
    if (strlen(wanted) != name.size || memcmp(wanted, name.data, name.size) != 0)
        return LANTERN_OK; /* no image under that name: a 404 */
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = sizeof(pixel_png);
    info.content_type      = "image/png";
    lantern_sha256(pixel_png, sizeof(pixel_png), info.sha256);
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.read                          = icon_read;
    return lantern_file_sink_set(sink, &info, &reader);
}

/* The android title, which the journal also gives as added */
static void fill_android_title(lantern_title_entry* title)
{
    static const char* const adventure[] = { "adventure" };
    title->platform                      = "android";
    title->title_id                      = "org.example.lumendrift";
    title->name                          = "Lumen Drift";
    title->release                       = "2026-03-01";
    title->genres                        = adventure;
    title->genre_count                   = 1;
}

/* ------------------------------------------- Cheat sets */

/* The cheat sets (§ 10) the library keeps, in memory, written to by clients with the scope cheats.write. The
 * server calls the callbacks below one at a time, but a text it has begun to send is read after the call that
 * gave it: so the text of a set is an immutable blob that is never freed (the demo does not run for long). */
typedef struct cheat_blob
{
    uint64_t size;
    uint8_t* bytes;
} cheat_blob;

typedef struct demo_cheat
{
    bool used;
    char id[32];
    char platform[32];
    char title_id[72];
    char build_id[72];
    char source[72];
    char note[128];
    char updated[32];
    uint64_t size;
    uint8_t sha256[32];
    cheat_blob* blob;
} demo_cheat;

#define CHEAT_MAX 32
static demo_cheat cheat_sets[CHEAT_MAX];

static void copy_text(char* out, size_t capacity, const char* from)
{
    snprintf(out, capacity, "%s", from == NULL ? "" : from);
}

static void cheat_time(char out[32])
{
    const time_t now = time(NULL);
    struct tm parts;
    gmtime_r(&now, &parts);
    strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &parts);
}

/* The text of a set: kept as is, and its size and SHA-256 */
static bool keep_text(demo_cheat* set, const char* text)
{
    const size_t size = strlen(text);
    cheat_blob* blob  = malloc(sizeof(*blob));
    uint8_t* bytes    = malloc(size == 0 ? 1 : size);
    if (blob == NULL || bytes == NULL)
    {
        free(blob);
        free(bytes);
        return false;
    }
    memcpy(bytes, text, size);
    blob->size  = size;
    blob->bytes = bytes;
    set->blob   = blob; /* the one before is still read by whoever has it */
    set->size   = size;
    lantern_sha256(bytes, size, set->sha256);
    cheat_time(set->updated);
    return true;
}

/* What identifies a set gives its id: the same set, the same id ("cs_" and 18 hex digits) */
static void cheat_id(demo_cheat* set)
{
    char identity[400];
    const int length = snprintf(identity, sizeof(identity), "%s\x1f%s\x1f%s\x1f%s\x1f", set->platform,
        set->title_id, set->build_id, set->source);
    uint8_t digest[32];
    char hex[65];
    lantern_sha256((const uint8_t*)identity, length > 0 ? (size_t)length : 0, digest);
    hex_of(digest, hex);
    snprintf(set->id, sizeof(set->id), "cs_%.18s", hex);
}

static lantern_status put_cheat_entry(lantern_cheat_sink* sink, const demo_cheat* set)
{
    lantern_cheat_entry entry = LANTERN_INIT(lantern_cheat_entry);
    entry.id                  = set->id;
    entry.platform            = set->platform;
    entry.title_id            = set->title_id;
    entry.build_id            = set->build_id;
    entry.source              = set->source;
    entry.note                = set->note;
    entry.updated             = set->updated;
    entry.size                = set->size;
    memcpy(entry.sha256, set->sha256, sizeof(entry.sha256));
    return lantern_cheat_sink_add(sink, &entry);
}

static demo_cheat* find_cheat_set(lantern_str id)
{
    for (size_t i = 0; i < CHEAT_MAX; ++i)
    {
        if (cheat_sets[i].used && strlen(cheat_sets[i].id) == id.size
            && memcmp(cheat_sets[i].id, id.data, id.size) == 0)
            return &cheat_sets[i];
    }
    return NULL;
}

/* Two sources for one build of a game, one for another */
static bool make_cheats(void)
{
    static const struct
    {
        const char* title_id;
        const char* build_id;
        const char* source;
        const char* note;
        const char* text;
    } seeds[] = {
        { "0100AB1200010000", "AB12CD34EF560789", "Community list", "Endless lamp oil",
            "[Endless lamp oil]\n04000000 0011A0B0 00000063\n" },
        { "0100AB1200010000", "AB12CD34EF560789", "Mira", "", "[Slow comets]\n04000000 0011A0C8 00000001\n" },
        { "0100CD3400020000", "0123456789ABCDEF", "Community list", "",
            "[Moon jump]\n04000000 00ABC010 0000FFFF\n" },
    };
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); ++i)
    {
        demo_cheat* set = &cheat_sets[i];
        set->used       = true;
        copy_text(set->platform, sizeof(set->platform), "switch");
        copy_text(set->title_id, sizeof(set->title_id), seeds[i].title_id);
        copy_text(set->build_id, sizeof(set->build_id), seeds[i].build_id);
        copy_text(set->source, sizeof(set->source), seeds[i].source);
        copy_text(set->note, sizeof(set->note), seeds[i].note);
        cheat_id(set);
        if (!keep_text(set, seeds[i].text))
            return false;
    }
    return true;
}

static lantern_status library_cheats(void* user, lantern_cheat_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    for (size_t i = 0; i < CHEAT_MAX; ++i)
    {
        if (!cheat_sets[i].used)
            continue;
        const lantern_status status = put_cheat_entry(sink, &cheat_sets[i]);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

static lantern_status cheat_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const cheat_blob* blob = user;
    if (offset >= blob->size)
    {
        *read = 0;
        return LANTERN_OK;
    }
    size_t take = size;
    if ((uint64_t)take > blob->size - offset)
        take = (size_t)(blob->size - offset);
    memcpy(out, blob->bytes + offset, take);
    *read = take;
    return LANTERN_OK;
}

static lantern_status library_cheat_file(
    void* user, lantern_str id, lantern_file_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    const demo_cheat* set = find_cheat_set(id);
    if (set == NULL)
        return LANTERN_OK; /* nothing under that id: a 404 */
    lantern_file_info info = LANTERN_INIT(lantern_file_info);
    info.size              = set->size;
    memcpy(info.sha256, set->sha256, sizeof(info.sha256));
    info.content_type                    = "text/plain; charset=utf-8";
    lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
    reader.user                          = set->blob;
    reader.read                          = cheat_read;
    return lantern_file_sink_set(sink, &info, &reader);
}

/* A set written: new, or, with `replacing`, the text and note of that set (the server has checked it) */
/* Events (§ 18.2): the library tells the server of what it changed by itself. The server hands over its
 * observer (and takes it back with NULL when it is freed); a change made inside a callback of the server (a
 * cheat set written during a request) is noted, and told once the request is answered: the observer is never
 * called from the server's own callbacks. */
#define PENDING_MAX 16
typedef struct pending_change
{
    char family[16];
    char platform[32];
    char title_id[40];
} pending_change;

static pthread_mutex_t observer_lock = PTHREAD_MUTEX_INITIALIZER;
static lantern_library_observer* observer;
static pending_change pending[PENDING_MAX];
static size_t pending_count;

static void library_observe(void* user, lantern_library_observer* given)
{
    (void)user;
    pthread_mutex_lock(&observer_lock);
    observer = given;
    pthread_mutex_unlock(&observer_lock);
}

static void note_change(const char* family, const char* platform, const char* title_id)
{
    pthread_mutex_lock(&observer_lock);
    if (pending_count < PENDING_MAX)
    {
        pending_change* change = &pending[pending_count++];
        copy_text(change->family, sizeof(change->family), family);
        copy_text(change->platform, sizeof(change->platform), platform);
        copy_text(change->title_id, sizeof(change->title_id), title_id);
    }
    pthread_mutex_unlock(&observer_lock);
}

static void tell_changes(void)
{
    lantern_library_change changes[PENDING_MAX];
    pthread_mutex_lock(&observer_lock);
    const size_t count = pending_count;
    for (size_t i = 0; i < count; ++i)
    {
        changes[i]          = LANTERN_INIT(lantern_library_change);
        changes[i].family   = (lantern_str) { pending[i].family, strlen(pending[i].family) };
        changes[i].platform = (lantern_str) { pending[i].platform, strlen(pending[i].platform) };
        changes[i].title_id = (lantern_str) { pending[i].title_id, strlen(pending[i].title_id) };
    }
    if (observer != NULL && count > 0)
        lantern_library_observer_changed(observer, changes, count);
    pending_count = 0;
    pthread_mutex_unlock(&observer_lock);
}

static lantern_status library_write_cheat(void* user, const lantern_cheat_write* write, lantern_str replacing,
    lantern_cheat_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    demo_cheat* set = NULL;
    if (replacing.size > 0)
    {
        set = find_cheat_set(replacing);
        if (set == NULL)
            return LANTERN_ERROR_USAGE;
    }
    else
    {
        for (size_t i = 0; i < CHEAT_MAX && set == NULL; ++i)
            if (!cheat_sets[i].used)
                set = &cheat_sets[i];
        if (set == NULL)
            return LANTERN_ERROR_LIMIT; /* the demo keeps CHEAT_MAX sets */
        memset(set, 0, sizeof(*set));
        copy_text(set->platform, sizeof(set->platform), write->platform);
        copy_text(set->title_id, sizeof(set->title_id), write->title_id);
        copy_text(set->build_id, sizeof(set->build_id), write->build_id);
        copy_text(set->source, sizeof(set->source), write->source);
        cheat_id(set);
    }
    copy_text(set->note, sizeof(set->note), write->note);
    if (!keep_text(set, write->text))
        return LANTERN_ERROR_LIMIT;
    set->used = true;
    note_change("cheats", set->platform, set->title_id);
    return put_cheat_entry(sink, set);
}

static lantern_status library_delete_cheat(void* user, lantern_str id, bool* found, lantern_error* error)
{
    (void)user;
    (void)error;
    demo_cheat* set = find_cheat_set(id);
    *found          = set != NULL;
    if (set != NULL)
    {
        set->used = false; /* its text stays for a reader that has begun */
        note_change("cheats", set->platform, set->title_id);
    }
    return LANTERN_OK;
}

/* Four titles: the first with all its sheet (an icon of the server's, a banner and a video elsewhere),
 * the others sparser */
static lantern_status library_titles(
    void* user, lantern_str languages, lantern_title_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    char url[160];
    char name[70];
    icon_name(name);
    snprintf(url, sizeof(url), "%s/v1/media/%s", DEMO_BASE, name);
    lantern_image_entry icon             = LANTERN_INIT(lantern_image_entry);
    icon.url                             = url;
    icon.has_width                       = true;
    icon.width                           = 1;
    icon.has_height                      = true;
    icon.height                          = 1;
    lantern_image_entry banner           = LANTERN_INIT(lantern_image_entry);
    banner.url                           = "https://images.example.org/lumen-drift-banner.jpg";
    banner.has_external                  = true;
    banner.external                      = true;
    const char* const genres[]           = { "adventure", "puzzle" };
    const char* const tags[]             = { "co-op", "space" };
    const char* const languages_[]       = { "en", "fr" };
    const lantern_rating_entry ratings[] = { { "PEGI", "7" } };

    lantern_title_entry lumen = LANTERN_INIT(lantern_title_entry);
    lumen.platform            = "switch";
    lumen.title_id            = "0100AB1200010000";
    lumen.language            = "en";
    lumen.name                = "Lumen Drift";
    lumen.publisher           = "Northwind Toys";
    lumen.developer           = "Northwind Toys";
    lumen.release             = "2025-11-02";
    lumen.updated             = "2026-10-28T19:02:11Z";
    lumen.genres              = genres;
    lumen.genre_count         = 2;
    lumen.tags                = tags;
    lumen.tag_count           = 2;
    lumen.has_players         = true;
    lumen.has_players_min     = true;
    lumen.players_min         = 1;
    lumen.has_players_max     = true;
    lumen.players_max         = 2;
    lumen.has_players_online  = true;
    lumen.players_online      = false;
    lumen.ratings             = ratings;
    lumen.rating_count        = 1;
    lumen.languages           = languages_;
    lumen.language_count      = 2;
    lumen.summary             = "Guide a drifting lantern between quiet planets.";
    lumen.icon                = &icon;
    lumen.banner              = &banner;
    lumen.screenshots         = &icon;
    lumen.screenshot_count    = 1;
    lumen.video_url           = "https://video.example.org/lumen-drift";
    lumen.video_external      = true;
    lantern_status status     = lantern_title_sink_add(sink, &lumen);
    if (status != LANTERN_OK)
        return status;

    const char* const platformer[] = { "platformer" };
    lantern_title_entry moth       = LANTERN_INIT(lantern_title_entry);
    moth.platform                  = "switch";
    moth.title_id                  = "0100CD3400020000";
    moth.language                  = "en";
    moth.name                      = "Copper Moth";
    moth.release                   = "2026-02-14";
    moth.genres                    = platformer;
    moth.genre_count               = 1;
    moth.summary                   = "A moth of copper looks for the moon.";
    if ((status = lantern_title_sink_add(sink, &moth)) != LANTERN_OK)
        return status;

    const char* const simulation[] = { "simulation" };
    lantern_title_entry tide       = LANTERN_INIT(lantern_title_entry);
    tide.platform                  = "switch";
    tide.title_id                  = "0100EF5600030000";
    tide.name                      = "Quiet Tide";
    tide.release                   = "2024-06-30";
    tide.genres                    = simulation;
    tide.genre_count               = 1;
    if ((status = lantern_title_sink_add(sink, &tide)) != LANTERN_OK)
        return status;

    lantern_title_entry android = LANTERN_INIT(lantern_title_entry);
    fill_android_title(&android);
    return lantern_title_sink_add(sink, &android);
}

/* The shelves: the four newest apps, and the games to play together */
static lantern_status library_sections(
    void* user, lantern_str languages, lantern_section_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    const char* newest[4];
    const size_t newest_index[4] = { 9, 8, 7, 6 };
    for (size_t i = 0; i < 4; ++i)
        newest[i] = packages[newest_index[i]].id;
    lantern_section_entry fresh = LANTERN_INIT(lantern_section_entry);
    fresh.id                    = "new";
    fresh.title                 = "New this month";
    fresh.apps                  = newest;
    fresh.app_count             = 4;
    lantern_status status       = lantern_section_sink_add(sink, &fresh);
    if (status != LANTERN_OK)
        return status;
    const char* together[4];
    for (size_t i = 0; i < 4; ++i)
        together[i] = packages[i].id;
    lantern_section_entry coop = LANTERN_INIT(lantern_section_entry);
    coop.id                    = "co-op";
    coop.title                 = "Play together";
    coop.apps                  = together;
    coop.app_count             = 4;
    return lantern_section_sink_add(sink, &coop);
}

/* The change journal: two changes in all. At 1 the newest app and the android title were added; at 2 an app
 * and a title, gone since, were removed. The epoch stays the same for as long as the process lives. */
#define JOURNAL_POSITION 2
static lantern_status library_journal_position(
    void* user, lantern_journal_position_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    return lantern_journal_position_set(sink, "demo-journal", JOURNAL_POSITION, 0);
}

static lantern_status library_app_changes(
    void* user, uint64_t after, lantern_str platform, lantern_app_changes_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    const size_t newest = APP_COUNT - 1;
    if (after < 1 && (platform.size == 0 || strcmp(platform.data, apps[newest].platform) == 0))
    {
        lantern_app_entry entry;
        fill_app_entry(newest, &entry);
        const lantern_status status = lantern_app_changes_sink_added(sink, &entry);
        if (status != LANTERN_OK)
            return status;
    }
    if (after < 2)
        return lantern_app_changes_sink_removed(sink, "a_retired00000000000");
    return LANTERN_OK;
}

static lantern_status library_title_changes(void* user, uint64_t after, lantern_str platform,
    lantern_str languages, lantern_title_changes_sink* sink, lantern_error* error)
{
    (void)user;
    (void)languages;
    (void)error;
    if (after < 1 && (platform.size == 0 || strcmp(platform.data, "android") == 0))
    {
        lantern_title_entry android = LANTERN_INIT(lantern_title_entry);
        fill_android_title(&android);
        const lantern_status status = lantern_title_changes_sink_added(sink, &android);
        if (status != LANTERN_OK)
            return status;
    }
    if (after < 2 && (platform.size == 0 || strcmp(platform.data, "switch") == 0))
        return lantern_title_changes_sink_removed(sink, "switch", "org.example.retired");
    return LANTERN_OK;
}

static int64_t clock_now(void* user)
{
    (void)user;
    return (int64_t)time(NULL);
}

/* -------------------------------------------------------------- The accounts */

/* The demo console's token and the phrase its device key is made from: the
 * same as the C++ demo's (cpp/examples/demo_accounts.hpp), for the demo only,
 * never a real device's. */
#define DEMO_TOKEN "et_demo-0123456789abcdef0123456789abcdef"
#define DEMO_KEY_PHRASE "Mira's fictional console key"
/* The seed of the server's grant key (§ 19.3), from a phrase: made at start */
static uint8_t grant_seed[32];

static const char* const all_scopes[]
    = { "library", "saves", "cheats", "cheats.write", "requests", "admin", "sync.read", "sync.write" };

/* mira, noor and the console's token, in the library's memory store */
static lantern_status make_accounts(lantern_account_store** out, lantern_error* error)
{
    lantern_status status = lantern_account_store_create_memory(NULL, out, error);
    if (status != LANTERN_OK)
        return status;
    const int64_t now         = clock_now(NULL);
    lantern_account_info mira = LANTERN_INIT(lantern_account_info);
    mira.name                 = "mira";
    mira.scopes               = all_scopes;
    mira.scope_count          = sizeof(all_scopes) / sizeof(all_scopes[0]);
    mira.created              = now;
    if ((status = lantern_account_store_add_account(*out, &mira, error)) != LANTERN_OK)
        return status;
    const char* const library_only[] = { "library" };
    lantern_account_info noor        = LANTERN_INIT(lantern_account_info);
    noor.name                        = "noor";
    noor.scopes                      = library_only;
    noor.scope_count                 = 1;
    noor.created                     = now;
    if ((status = lantern_account_store_add_account(*out, &noor, error)) != LANTERN_OK)
        return status;
    uint8_t seed[32];
    lantern_sha256((const uint8_t*)DEMO_KEY_PHRASE, strlen(DEMO_KEY_PHRASE), seed);
    lantern_device_key* key = NULL;
    if ((status = lantern_device_key_from_seed(seed, NULL, &key, error)) != LANTERN_OK)
        return status;
    uint8_t public_key[32];
    lantern_device_key_public_key(key, public_key);
    lantern_device_key_free(key);
    const lantern_str token = { DEMO_TOKEN, strlen(DEMO_TOKEN) };
    const lantern_str owner = { "mira", 4 };
    const lantern_str name  = { "Mira's console", 14 };
    return lantern_account_store_add_token(*out, token, owner, name, all_scopes,
        sizeof(all_scopes) / sizeof(all_scopes[0]), public_key, now, NULL, error);
}

/* ------------------------------------------------------------------ HTTP */

#define MAX_HEAD 65536
#define MAX_HEADERS 64

static volatile sig_atomic_t stopping;
static atomic_int active; /* the connections being served */

static void on_signal(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static bool write_all(int fd, const void* data, size_t size)
{
    const char* bytes = data;
    while (size > 0)
    {
        const ssize_t sent = send(fd, bytes, size, 0);
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent <= 0)
            return false;
        bytes += sent;
        size -= (size_t)sent;
    }
    return true;
}

/* A growing text, for a response's head */
typedef struct text
{
    char* data;
    size_t size;
    size_t capacity;
} text;

static bool text_append(text* out, const char* data, size_t size)
{
    if (out->size + size + 1 > out->capacity)
    {
        size_t capacity = out->capacity > 0 ? out->capacity : 1024;
        while (out->size + size + 1 > capacity)
            capacity *= 2;
        char* grown = realloc(out->data, capacity);
        if (grown == NULL)
            return false;
        out->data     = grown;
        out->capacity = capacity;
    }
    memcpy(out->data + out->size, data, size);
    out->size += size;
    out->data[out->size] = '\0';
    return true;
}

static bool text_puts(text* out, const char* data)
{
    return text_append(out, data, strlen(data));
}

/* The answer: the head, then the body or the file's bytes (nothing for HEAD) */
/* Milliseconds of a clock that never goes back: what a stream is stepped by */
static uint64_t steady_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
}

/* Waits up to `step` milliseconds for the client to say something: false once it has left. What it sends
 * meanwhile (a request has been read already) is not read; it only keeps the wait from sleeping. */
static bool client_stays(int fd, int step)
{
    struct pollfd watched = { fd, POLLIN, 0 };
    const int ready       = poll(&watched, 1, step);
    if (ready < 0)
        return errno == EINTR;
    if (ready == 0)
        return true;
    if ((watched.revents & (POLLERR | POLLNVAL)) != 0)
        return false;
    char byte;
    const ssize_t peeked = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (peeked == 0 || (peeked < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
        return false;
    struct timespec pause = { 0, (long)step * 1000 * 1000 };
    nanosleep(&pause, NULL);
    return true;
}

/* A stream (§ 18.1), after its head: stepped every few tens of milliseconds until it ends or the client
 * leaves */
static void send_stream(int fd, lantern_server_response* response)
{
    const uint64_t began = steady_ms();
    for (;;)
    {
        lantern_str chunk = { NULL, 0 };
        const bool more   = lantern_server_response_step(response, steady_ms() - began, &chunk, NULL);
        if (chunk.size > 0 && !write_all(fd, chunk.data, chunk.size))
            return;
        if (!more || !client_stays(fd, 20))
            return;
    }
}

static void send_response(int fd, lantern_server_response* response, bool head_only)
{
    text head = { NULL, 0, 0 };
    char line[128];
    const uint16_t status = lantern_server_response_status(response);
    snprintf(line, sizeof(line), "HTTP/1.1 %u %s\r\n", (unsigned)status, lantern_server_status_text(status));
    bool built = text_puts(&head, line);
    for (size_t i = 0, count = lantern_server_response_header_count(response); built && i < count; ++i)
    {
        const lantern_header header = lantern_server_response_header(response, i);
        built = text_append(&head, header.name.data, header.name.size) && text_puts(&head, ": ")
            && text_append(&head, header.value.data, header.value.size) && text_puts(&head, "\r\n");
    }
    const time_t now = time(NULL);
    struct tm utc;
    gmtime_r(&now, &utc);
    char date[64];
    strftime(date, sizeof(date), "Date: %a, %d %b %Y %H:%M:%S GMT\r\n", &utc);
    built = built && text_puts(&head, date) && text_puts(&head, "Connection: close\r\n\r\n");
    if (built && write_all(fd, head.data, head.size) && !head_only)
    {
        const lantern_str body = lantern_server_response_body(response);
        uint64_t length        = 0;
        if (lantern_server_response_is_stream(response))
        {
            send_stream(fd, response);
        }
        else if (lantern_server_response_file(response, &length))
        {
            uint8_t chunk[65536];
            for (uint64_t position = 0; position < length;)
            {
                size_t read = 0;
                if (lantern_server_response_read_file(response, position, chunk, sizeof(chunk), &read, NULL)
                        != LANTERN_OK
                    || read == 0 || !write_all(fd, chunk, read))
                    break;
                position += read;
            }
        }
        else if (body.size > 0)
        {
            write_all(fd, body.data, body.size);
        }
    }
    free(head.data);
}

static void send_plain(int fd, unsigned status, const char* reason)
{
    char message[256];
    const int length = snprintf(message, sizeof(message),
        "HTTP/1.1 %u %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, reason);
    if (length > 0)
        write_all(fd, message, (size_t)length);
}

typedef struct connection
{
    lantern_server* served;
    int fd;
    char remote[INET_ADDRSTRLEN];
} connection;

/* The head's lines, split in place at CRLF; false when it is not one of a request */
static bool parse_head(
    char* head, char** method, char** target, lantern_header* headers, size_t* header_count)
{
    char* line_end = strstr(head, "\r\n");
    if (line_end == NULL)
        return false;
    *line_end   = '\0';
    *method     = head;
    char* space = strchr(head, ' ');
    if (space == NULL)
        return false;
    *space  = '\0';
    *target = space + 1;
    space   = strchr(*target, ' ');
    if (space == NULL || strncmp(space + 1, "HTTP/1.", 7) != 0)
        return false;
    *space        = '\0';
    *header_count = 0;
    char* line    = line_end + 2;
    while (*line != '\0')
    {
        line_end = strstr(line, "\r\n");
        if (line_end == NULL)
            return false;
        *line_end   = '\0';
        char* colon = strchr(line, ':');
        if (colon == NULL || colon == line || *header_count >= MAX_HEADERS)
            return false;
        *colon      = '\0';
        char* value = colon + 1;
        while (*value == ' ' || *value == '\t')
            ++value;
        headers[*header_count].name.data  = line;
        headers[*header_count].name.size  = strlen(line);
        headers[*header_count].value.data = value;
        headers[*header_count].value.size = strlen(value);
        ++*header_count;
        line = line_end + 2;
    }
    return true;
}

static void* serve_connection(void* argument)
{
    connection* conn       = argument;
    const int fd           = conn->fd;
    struct timeval timeout = { 10, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    char* buffer = malloc(MAX_HEAD + 1);
    if (buffer == NULL)
        goto done;
    size_t have    = 0;
    char* head_end = NULL;
    while (head_end == NULL)
    {
        if (have >= MAX_HEAD)
        {
            send_plain(fd, 431, "Request Header Fields Too Large");
            goto done;
        }
        const ssize_t got = recv(fd, buffer + have, MAX_HEAD - have, 0);
        if (got <= 0)
            goto done;
        have += (size_t)got;
        buffer[have] = '\0';
        head_end     = strstr(buffer, "\r\n\r\n");
    }
    const size_t head_size = (size_t)(head_end - buffer) + 4;
    /* The head's last line ends at the first of the blank line's CRLFs */
    head_end[2] = '\0';

    char* method = NULL;
    char* target = NULL;
    lantern_header headers[MAX_HEADERS];
    size_t header_count = 0;
    if (!parse_head(buffer, &method, &target, headers, &header_count))
    {
        send_plain(fd, 400, "Bad Request");
        goto done;
    }
    size_t body_size = 0;
    for (size_t i = 0; i < header_count; ++i)
    {
        if (strcasecmp(headers[i].name.data, "Transfer-Encoding") == 0)
        {
            send_plain(fd, 501, "Not Implemented");
            goto done;
        }
        if (strcasecmp(headers[i].name.data, "Content-Length") == 0)
        {
            char* end             = NULL;
            const unsigned long n = strtoul(headers[i].value.data, &end, 10);
            if (end == headers[i].value.data || *end != '\0' || n > (1UL << 20))
            {
                send_plain(
                    fd, n > (1UL << 20) ? 413 : 400, n > (1UL << 20) ? "Content Too Large" : "Bad Request");
                goto done;
            }
            body_size = (size_t)n;
        }
    }
    /* The body: what came with the head, then the rest; a route that takes none ignores it */
    uint8_t* body = malloc(body_size > 0 ? body_size : 1);
    if (body == NULL)
        goto done;
    size_t body_have = have - head_size;
    if (body_have > body_size)
        body_have = body_size;
    memcpy(body, buffer + head_size, body_have);
    while (body_have < body_size)
    {
        const ssize_t got = recv(fd, body + body_have, body_size - body_have, 0);
        if (got <= 0)
        {
            free(body);
            goto done;
        }
        body_have += (size_t)got;
    }

    lantern_server_request request    = LANTERN_INIT(lantern_server_request);
    request.method.data               = method;
    request.method.size               = strlen(method);
    request.target.data               = target;
    request.target.size               = strlen(target);
    request.headers                   = headers;
    request.header_count              = header_count;
    request.body                      = body;
    request.body_size                 = body_size;
    request.scheme.data               = "http";
    request.scheme.size               = 4;
    request.remote.data               = conn->remote;
    request.remote.size               = strlen(conn->remote);
    lantern_server_response* response = NULL;
    lantern_error error;
    lantern_error_init(&error);
    const uint64_t first  = steady_ms();
    lantern_status status = lantern_server_handle(conn->served, &request, &response, &error);
    /* A long poll with nothing to say yet (§ 18.3) is held until an event comes or its time is up, then the
     * same request is handed to the server again */
    uint32_t hold_ms = 0;
    uint64_t mark    = 0;
    while (status == LANTERN_OK && lantern_server_response_hold(response, &hold_ms, &mark))
    {
        lantern_server_response_free(response);
        response                 = NULL;
        const uint64_t held_from = steady_ms();
        bool stays               = true;
        for (uint64_t held = 0; stays && held < hold_ms && lantern_server_event_mark(conn->served) == mark;
             held          = steady_ms() - held_from)
            stays = client_stays(fd, (int)(hold_ms - held < 20 ? hold_ms - held : 20));
        if (!stays)
            goto left;
        request.resumed   = true;
        request.waited_ms = steady_ms() - first;
        status            = lantern_server_handle(conn->served, &request, &response, &error);
    }
    if (status == LANTERN_OK)
    {
        send_response(fd, response, strcmp(method, "HEAD") == 0);
        lantern_server_response_free(response);
    }
    else
    {
        fprintf(stderr, "demo server: %s\n", error.detail);
        send_plain(fd, 500, "Internal Server Error");
    }
left:
    /* What the request changed in the library (a cheat set written) is told now: not from the callback */
    tell_changes();
    free(body);

done:
    free(buffer);
    close(fd);
    free(conn);
    atomic_fetch_sub(&active, 1);
    return NULL;
}

static int listen_on(unsigned port, unsigned* bound)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    const int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr
        = htonl(0x7f000001u); /* 127.0.0.1; INADDR_LOOPBACK is hidden by _POSIX_C_SOURCE on macOS */
    address.sin_port = htons((uint16_t)port);
    socklen_t length = sizeof(address);
    if (bind(fd, (struct sockaddr*)&address, sizeof(address)) != 0 || listen(fd, 64) != 0
        || getsockname(fd, (struct sockaddr*)&address, &length) != 0)
    {
        close(fd);
        return -1;
    }
    *bound = ntohs(address.sin_port);
    return fd;
}

static void serve(int listener, lantern_server* served)
{
    while (!stopping)
    {
        struct pollfd wait = { listener, POLLIN, 0 };
        if (poll(&wait, 1, 200) <= 0)
            continue;
        struct sockaddr_in peer;
        socklen_t length = sizeof(peer);
        const int fd     = accept(listener, (struct sockaddr*)&peer, &length);
        if (fd < 0)
            continue;
        connection* conn = calloc(1, sizeof(*conn));
        pthread_t thread;
        if (conn == NULL)
        {
            close(fd);
            continue;
        }
        conn->fd     = fd;
        conn->served = served;
        inet_ntop(AF_INET, &peer.sin_addr, conn->remote, sizeof(conn->remote));
        atomic_fetch_add(&active, 1);
        if (pthread_create(&thread, NULL, serve_connection, conn) != 0)
        {
            atomic_fetch_sub(&active, 1);
            close(fd);
            free(conn);
            continue;
        }
        pthread_detach(thread);
    }
}

/* The mirror of § 19.2: a second server of the same files, with no account and no token, on a port of its own
 */
typedef struct mirror
{
    int listener;
    lantern_server* served;
} mirror;

static void* serve_mirror(void* argument)
{
    const mirror* other = argument;
    serve(other->listener, other->served);
    return NULL;
}

static int fail_with(const char* what, const lantern_error* error)
{
    fprintf(stderr, "demo server: %s: %s\n", what, error->detail);
    return 1;
}

/* ---------------------------------------------------- A static library */

/* The folder sink (folder_sink.h) is in a file of its own, so that the example the website shows stays short
 */
/* The time the export is made, UTC: the core has no clock */
static void utc_now(char out[32])
{
    const time_t now = time(NULL);
    struct tm parts;
    gmtime_r(&now, &parts);
    strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &parts);
}

static int export_static(lantern_library* library, const char* out, unsigned page_size)
{
    static folder_sink folder;
    if (snprintf(folder.root, sizeof(folder.root), "%s", out) >= (int)sizeof(folder.root))
    {
        fprintf(stderr, "demo server: the folder's name is too long\n");
        return 1;
    }
    if (mkdir(out, 0777) != 0 && errno != EEXIST)
    {
        fprintf(stderr, "demo server: cannot make %s: %s\n", out, strerror(errno));
        return 1;
    }
    lantern_error error;
    lantern_error_init(&error);
    lantern_static_sink_callbacks callbacks = LANTERN_INIT(lantern_static_sink_callbacks);
    callbacks.user                          = &folder;
    callbacks.read_handshake                = folder_read_handshake;
    callbacks.has_tree                      = folder_has_tree;
    callbacks.remove_tree                   = folder_remove_tree;
    callbacks.begin                         = folder_begin;
    callbacks.append                        = folder_append;
    callbacks.end                           = folder_end;
    lantern_static_sink* sink               = NULL;
    if (lantern_static_sink_create(&callbacks, NULL, &sink, &error) != LANTERN_OK)
        return fail_with("sink", &error);

    char generated[32];
    utc_now(generated);
    lantern_static_export_options options  = LANTERN_INIT(lantern_static_export_options);
    options.uid                            = DEMO_UID;
    options.name                           = "Demo shelf (C)";
    options.generated                      = generated;
    options.software_name                  = "lantern-sdk C demo";
    options.software_version               = "0.1";
    options.page_size                      = page_size;
    lantern_static_export_summary* summary = NULL;
    const lantern_status status
        = lantern_export_static_library(library, sink, &options, NULL, &summary, &error);
    lantern_static_sink_free(sink);
    if (status != LANTERN_OK)
        return fail_with("export", &error);
    printf("wrote %zu documents, %zu files and %zu chunk indexes to %s (",
        lantern_static_export_summary_documents(summary), lantern_static_export_summary_files(summary),
        lantern_static_export_summary_indexes(summary), out);
    for (size_t i = 0; i < lantern_static_export_summary_platform_count(summary); ++i)
    {
        const lantern_str platform = lantern_static_export_summary_platform_at(summary, i);
        printf("%s%.*s", i > 0 ? ", " : "", (int)platform.size, platform.data);
    }
    printf(")\n");
    lantern_static_export_summary_free(summary);
    return 0;
}

int main(int argc, char** argv)
{
    unsigned port         = 0;
    const char* export_to = NULL;
    unsigned page_size    = 0;
    bool with_accounts    = false;
    bool is_private       = false;
    bool no_encrypted     = false;
    int first             = 1;
    if (argc >= 3 && strcmp(argv[1], "--export") == 0)
    {
        export_to = argv[2];
        first     = argc;
        if (argc == 5 && strcmp(argv[3], "--page-size") == 0)
        {
            const long given = strtol(argv[4], NULL, 10);
            if (given < 1 || given > 1000)
            {
                fprintf(stderr, "demo server: --page-size is 1 to 1000\n");
                return 2;
            }
            page_size = (unsigned)given;
        }
        else if (argc != 3)
        {
            fprintf(stderr, "usage: lantern_c_demo_server --export OUT [--page-size N]\n");
            return 2;
        }
    }
    for (int i = first; i < argc; ++i)
    {
        if (strcmp(argv[i], "--accounts") == 0)
        {
            with_accounts = true;
            continue;
        }
        if (strcmp(argv[i], "--private") == 0)
        {
            with_accounts = true;
            is_private    = true;
            continue;
        }
        if (strcmp(argv[i], "--no-encrypted-saves") == 0)
        {
            with_accounts = true;
            no_encrypted  = true;
            continue;
        }
        char* end        = NULL;
        const long given = strtol(argv[i], &end, 10);
        if (end == argv[i] || *end != '\0' || given < 0 || given > 65535)
        {
            fprintf(stderr,
                "usage: lantern_c_demo_server [port] [--accounts] [--private] [--no-encrypted-saves]\n");
            return 2;
        }
        port = (unsigned)given;
    }
    /* The mirror's port is known before the apps are listed: they name it */
    unsigned mirror_port = 0;
    mirror other         = { -1, NULL };
    if (export_to == NULL && (other.listener = listen_on(0, &mirror_port)) < 0)
    {
        fprintf(stderr, "demo server: cannot listen for the mirror\n");
        return 1;
    }
    static const char grant_phrase[] = "The demo shelf's fictional grant key";
    lantern_sha256((const uint8_t*)grant_phrase, sizeof(grant_phrase) - 1, grant_seed);
    if (!make_packages() || !make_indexes(mirror_port) || !make_brews(mirror_port) || !make_cheats())
    {
        fprintf(stderr, "demo server: out of memory\n");
        return 1;
    }

    lantern_error error;
    lantern_error_init(&error);
    lantern_random* random   = NULL;
    lantern_clock* clock     = NULL;
    lantern_library* library = NULL;
    if (lantern_random_create_system(NULL, &random, &error) != LANTERN_OK)
        return fail_with("random", &error);
    lantern_clock_callbacks clock_callbacks = LANTERN_INIT(lantern_clock_callbacks);
    clock_callbacks.unix_seconds            = clock_now;
    if (lantern_clock_create(&clock_callbacks, NULL, &clock, &error) != LANTERN_OK)
        return fail_with("clock", &error);
    lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
    callbacks.platforms                 = library_platforms;
    callbacks.apps                      = library_apps;
    callbacks.file                      = library_file;
    callbacks.media                     = library_media;
    callbacks.titles                    = library_titles;
    callbacks.sections                  = library_sections;
    callbacks.journal_position          = library_journal_position;
    callbacks.app_changes               = library_app_changes;
    callbacks.title_changes             = library_title_changes;
    callbacks.homebrew                  = library_homebrew;
    callbacks.cheats                    = library_cheats;
    callbacks.cheat_file                = library_cheat_file;
    callbacks.write_cheat               = library_write_cheat;
    callbacks.delete_cheat              = library_delete_cheat;
    callbacks.chunk_index               = library_chunk_index;
    callbacks.observe                   = library_observe;
    if (lantern_library_create(&callbacks, NULL, &library, &error) != LANTERN_OK)
        return fail_with("library", &error);
    if (export_to != NULL)
    {
        const int exported = export_static(library, export_to, page_size);
        lantern_library_free(library);
        lantern_clock_free(clock);
        lantern_random_free(random);
        return exported;
    }

    lantern_account_store* accounts = NULL;
    if (with_accounts && make_accounts(&accounts, &error) != LANTERN_OK)
        return fail_with("accounts", &error);

    /* The requests for games (§ 11) need accounts: the library's own store, in memory */
    lantern_request_store* requests = NULL;
    if (with_accounts && lantern_request_store_create_memory(NULL, &requests, &error) != LANTERN_OK)
        return fail_with("requests", &error);

    /* The save backups (§ 9) need accounts too: the library's own store, in memory */
    lantern_save_store* saves = NULL;
    if (with_accounts && lantern_save_store_create_memory(NULL, &saves, &error) != LANTERN_OK)
        return fail_with("saves", &error);

    /* The sync data (§ 20) too: the library's own store, in memory; it draws its generations from `random` */
    lantern_sync_store* sync = NULL;
    if (with_accounts && lantern_sync_store_create_memory(random, 0, NULL, &sync, &error) != LANTERN_OK)
        return fail_with("sync", &error);

    const char* const origins[]    = { DEMO_ORIGIN };
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = DEMO_UID;
    options.name                   = "Demo shelf (C)";
    options.base                   = DEMO_BASE;
    options.scheme                 = "http";
    options.cors_origins           = origins;
    options.cors_origin_count      = 1;
    options.software_name          = "lantern-sdk C demo";
    options.software_version       = "0.1";
    options.accounts               = accounts;
    options.requests               = requests;
    options.saves                  = saves;
    options.sync                   = sync;
    options.no_encrypted_saves     = no_encrypted;
    options.require_auth           = is_private;
    options.deltas                 = true;
    options.grant_seed             = grant_seed;
    options.events                 = true;
    options.heartbeat              = 5;
    options.wait_limit             = 30;
    lantern_server* server         = NULL;
    if (lantern_server_create(&options, library, random, clock, NULL, &server, &error) != LANTERN_OK)
        return fail_with("server", &error);

    /* The mirror: the same files through a library of its own */
    lantern_library* mirror_library = NULL;
    lantern_server_options mirrored = LANTERN_INIT(lantern_server_options);
    mirrored.uid                    = DEMO_UID;
    mirrored.name                   = "Demo mirror (C)";
    mirrored.base                   = DEMO_BASE;
    mirrored.scheme                 = "http";
    if (lantern_library_create(&callbacks, NULL, &mirror_library, &error) != LANTERN_OK
        || lantern_server_create(&mirrored, mirror_library, random, clock, NULL, &other.served, &error)
            != LANTERN_OK)
        return fail_with("mirror", &error);

    unsigned bound     = 0;
    const int listener = listen_on(port, &bound);
    if (listener < 0)
    {
        fprintf(stderr, "demo server: cannot listen on 127.0.0.1:%u\n", port);
        return 1;
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    /* A client that leaves mid-answer is a failed send, not a signal */
    signal(SIGPIPE, SIG_IGN);
    printf("http://127.0.0.1:%u/\n", bound);
    fflush(stdout);
    pthread_t mirror_thread;
    if (pthread_create(&mirror_thread, NULL, serve_mirror, &other) != 0)
        return fail_with("mirror", &error);
    serve(listener, server);
    pthread_join(mirror_thread, NULL);
    /* The streams say `shutdown` and end, the held long polls answer (L-18.2-2) */
    lantern_server_shutdown(server);
    close(listener);
    close(other.listener);
    /* The connections being served finish first: they use the server */
    for (int waited = 0; atomic_load(&active) > 0 && waited < 100; ++waited)
    {
        struct timespec pause = { 0, 50 * 1000 * 1000 };
        nanosleep(&pause, NULL);
    }
    lantern_server_free(other.served);
    lantern_library_free(mirror_library);
    lantern_server_free(server);
    lantern_sync_store_free(sync);
    lantern_save_store_free(saves);
    lantern_request_store_free(requests);
    lantern_account_store_free(accounts);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    return 0;
}
