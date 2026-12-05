/* The save backups (§ 9) of a server, through the C API (lantern_server_*): the app's callbacks over its own
 * store and the library's, in memory; a save in one request, listed, read back and removed, an upload in
 * chunks, an encrypted backup kept as sent (or refused), what is not offered is not, and a failing callback
 * is told. Every name here is made up. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "support.h"
#include "tests.h"

#define BASE "/api/lantern"
#define LAMP "0100AB1200010000"
#define SAVES_MAX 6
#define UPLOADS_MAX 3
#define MIRA "et_mira-0123456789abcdef0123456789abcdef"
#define NOOR "et_noor-0123456789abcdef0123456789abcdef"
#define INES "et_ines-0123456789abcdef0123456789abcdef"

/* A backup as the callbacks' store keeps it: the fields in text, the bytes in a buffer of its own */
typedef struct kept_save
{
    bool used;
    char user[24];
    char platform[16];
    char title_id[24];
    char save_id[40];
    char created[32];
    char kind[16];
    char encryption_scheme[32];
    char encryption_key_id[24];
    uint64_t size;
    uint8_t sha256[32];
    uint8_t* bytes;
} kept_save;

typedef struct kept_upload
{
    bool used;
    char id[48];
    char user[24];
    char platform[16];
    char title_id[24];
    char kind[16];
    char encryption_scheme[32];
    char encryption_key_id[24];
    uint64_t size;
    uint8_t sha256[32];
    int64_t expires;
    uint8_t* bytes;
    uint64_t held;
} kept_upload;

typedef struct store_state
{
    kept_save saves[SAVES_MAX];
    kept_upload uploads[UPLOADS_MAX];
    int opened;
    int appended;
    int kept;
    int dropped;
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

static void copy_text_to(char* out, size_t size, const char* text)
{
    snprintf(out, size, "%s", text == NULL ? "" : text);
}

static lantern_status fail_if_asked(store_state* state, lantern_error* error)
{
    if (state->failing == LANTERN_OK)
        return LANTERN_OK;
    lantern_error_set(error, state->failing, "the disk is gone");
    return state->failing;
}

static lantern_stored_save entry_of(const kept_save* s)
{
    lantern_stored_save entry = LANTERN_INIT(lantern_stored_save);
    entry.platform            = s->platform;
    entry.title_id            = s->title_id;
    entry.save_id             = s->save_id;
    entry.created             = s->created;
    entry.size                = s->size;
    memcpy(entry.sha256, s->sha256, 32);
    entry.kind              = s->kind;
    entry.encryption_scheme = s->encryption_scheme;
    entry.encryption_key_id = s->encryption_key_id;
    return entry;
}

static lantern_status cb_saves(void* user, lantern_str account, lantern_save_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < SAVES_MAX; ++i)
    {
        if (!state->saves[i].used || !same(state->saves[i].user, account))
            continue;
        const lantern_stored_save entry = entry_of(&state->saves[i]);
        if (lantern_save_sink_add(sink, &entry) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    }
    return LANTERN_OK;
}

/* Reads from the kept bytes: they stay until the store goes */
static lantern_status read_kept(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const kept_save* s = user;
    *read              = 0;
    if (offset < s->size)
    {
        *read = (size_t)(s->size - offset < size ? s->size - offset : size);
        memcpy(out, s->bytes + offset, *read);
    }
    return LANTERN_OK;
}

static lantern_status cb_archive(
    void* user, lantern_str account, lantern_str save_id, lantern_file_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < SAVES_MAX; ++i)
    {
        kept_save* s = &state->saves[i];
        if (!s->used || !same(s->user, account) || !same(s->save_id, save_id))
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = s->size;
        memcpy(info.sha256, s->sha256, 32);
        info.content_type = s->encryption_scheme[0] != '\0' ? "application/octet-stream" : "application/zip";
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = s;
        reader.read                          = read_kept;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return LANTERN_OK;
}

static lantern_status cb_drop(
    void* user, lantern_str account, lantern_str save_id, bool* found, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    *found = false;
    for (size_t i = 0; i < SAVES_MAX; ++i)
    {
        kept_save* s = &state->saves[i];
        if (!s->used || !same(s->user, account) || !same(s->save_id, save_id))
            continue;
        free(s->bytes);
        memset(s, 0, sizeof(*s));
        *found = true;
        ++state->dropped;
    }
    return LANTERN_OK;
}

static kept_upload* find_upload(store_state* state, lantern_str id)
{
    for (size_t i = 0; i < UPLOADS_MAX; ++i)
        if (state->uploads[i].used && same(state->uploads[i].id, id))
            return &state->uploads[i];
    return NULL;
}

static lantern_status put_upload(lantern_upload_sink* sink, const kept_upload* u)
{
    lantern_stored_save save = LANTERN_INIT(lantern_stored_save);
    save.platform            = u->platform;
    save.title_id            = u->title_id;
    save.size                = u->size;
    memcpy(save.sha256, u->sha256, 32);
    save.kind                    = u->kind;
    save.encryption_scheme       = u->encryption_scheme;
    save.encryption_key_id       = u->encryption_key_id;
    lantern_stored_upload upload = LANTERN_INIT(lantern_stored_upload);
    upload.id                    = u->id;
    upload.user                  = u->user;
    upload.save                  = &save;
    upload.expires               = u->expires;
    upload.offset                = u->held;
    return lantern_upload_sink_add(sink, &upload);
}

static lantern_status cb_open_upload(void* user, const lantern_stored_upload* upload, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < UPLOADS_MAX; ++i)
    {
        kept_upload* u = &state->uploads[i];
        if (u->used)
            continue;
        memset(u, 0, sizeof(*u));
        u->used = true;
        copy_text_to(u->id, sizeof(u->id), upload->id);
        copy_text_to(u->user, sizeof(u->user), upload->user);
        copy_text_to(u->platform, sizeof(u->platform), upload->save->platform);
        copy_text_to(u->title_id, sizeof(u->title_id), upload->save->title_id);
        copy_text_to(u->kind, sizeof(u->kind), upload->save->kind);
        copy_text_to(u->encryption_scheme, sizeof(u->encryption_scheme), upload->save->encryption_scheme);
        copy_text_to(u->encryption_key_id, sizeof(u->encryption_key_id), upload->save->encryption_key_id);
        u->size    = upload->save->size;
        u->expires = upload->expires;
        memcpy(u->sha256, upload->save->sha256, 32);
        u->bytes = malloc(u->size == 0 ? 1 : (size_t)u->size);
        ++state->opened;
        return u->bytes != NULL ? LANTERN_OK : LANTERN_ERROR_LIMIT;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_upload(void* user, lantern_str id, lantern_upload_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    const kept_upload* u = find_upload(state, id);
    return u == NULL ? LANTERN_OK : put_upload(sink, u);
}

static lantern_status cb_uploads(void* user, lantern_upload_sink* sink, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < UPLOADS_MAX; ++i)
        if (state->uploads[i].used && put_upload(sink, &state->uploads[i]) != LANTERN_OK)
            return LANTERN_ERROR_USAGE;
    return LANTERN_OK;
}

static lantern_status cb_append(
    void* user, lantern_str id, const uint8_t* bytes, size_t size, uint64_t* offset, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    kept_upload* u = find_upload(state, id);
    if (u == NULL || u->held + size > u->size)
        return LANTERN_ERROR_LIMIT;
    if (size > 0)
        memcpy(u->bytes + u->held, bytes, size);
    u->held += size;
    *offset = u->held;
    ++state->appended;
    return LANTERN_OK;
}

static lantern_status cb_truncate(void* user, lantern_str id, uint64_t size, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    kept_upload* u = find_upload(state, id);
    if (u == NULL || size > u->held)
        return LANTERN_ERROR_LIMIT;
    u->held = size;
    return LANTERN_OK;
}

static lantern_status cb_upload_state(
    void* user, lantern_str id, lantern_upload_state* out, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    const kept_upload* u = find_upload(state, id);
    if (u == NULL)
        return LANTERN_ERROR_LIMIT;
    lantern_sha256(u->bytes, (size_t)u->held, out->sha256);
    out->head_size = u->held < sizeof(out->head) ? (size_t)u->held : sizeof(out->head);
    memcpy(out->head, u->bytes, out->head_size);
    return LANTERN_OK;
}

static lantern_status cb_keep_upload(
    void* user, lantern_str id, const lantern_stored_save* save, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    kept_upload* u = find_upload(state, id);
    if (u == NULL)
        return LANTERN_ERROR_LIMIT;
    for (size_t i = 0; i < SAVES_MAX; ++i)
    {
        kept_save* s = &state->saves[i];
        if (s->used)
            continue;
        memset(s, 0, sizeof(*s));
        s->used = true;
        copy_text_to(s->user, sizeof(s->user), u->user);
        copy_text_to(s->platform, sizeof(s->platform), save->platform);
        copy_text_to(s->title_id, sizeof(s->title_id), save->title_id);
        copy_text_to(s->save_id, sizeof(s->save_id), save->save_id);
        copy_text_to(s->created, sizeof(s->created), save->created);
        copy_text_to(s->kind, sizeof(s->kind), save->kind);
        copy_text_to(s->encryption_scheme, sizeof(s->encryption_scheme), save->encryption_scheme);
        copy_text_to(s->encryption_key_id, sizeof(s->encryption_key_id), save->encryption_key_id);
        s->size  = save->size;
        s->bytes = u->bytes;
        memcpy(s->sha256, save->sha256, 32);
        memset(u, 0, sizeof(*u));
        ++state->kept;
        return LANTERN_OK;
    }
    return LANTERN_ERROR_LIMIT;
}

static lantern_status cb_abandon(void* user, lantern_str id, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    kept_upload* u = find_upload(state, id);
    if (u != NULL)
    {
        free(u->bytes);
        memset(u, 0, sizeof(*u));
    }
    return LANTERN_OK;
}

static lantern_status cb_forget(void* user, lantern_str account, lantern_error* error)
{
    store_state* state = user;
    if (fail_if_asked(state, error) != LANTERN_OK)
        return state->failing;
    for (size_t i = 0; i < SAVES_MAX; ++i)
    {
        if (!state->saves[i].used || !same(state->saves[i].user, account))
            continue;
        free(state->saves[i].bytes);
        memset(&state->saves[i], 0, sizeof(state->saves[i]));
    }
    for (size_t i = 0; i < UPLOADS_MAX; ++i)
    {
        if (!state->uploads[i].used || !same(state->uploads[i].user, account))
            continue;
        free(state->uploads[i].bytes);
        memset(&state->uploads[i], 0, sizeof(state->uploads[i]));
    }
    ++state->forgotten;
    return LANTERN_OK;
}

static void cb_release(void* user)
{
    store_state* state = user;
    for (size_t i = 0; i < SAVES_MAX; ++i)
        free(state->saves[i].bytes);
    for (size_t i = 0; i < UPLOADS_MAX; ++i)
        free(state->uploads[i].bytes);
    memset(state->saves, 0, sizeof(state->saves));
    memset(state->uploads, 0, sizeof(state->uploads));
    ++state->released;
}

/* Never the same bytes twice: two backups must not share an id */
static lantern_status fill_random(void* user, uint8_t* out, size_t size)
{
    (void)user;
    static uint32_t drawn;
    for (size_t i = 0; i < size; ++i)
        out[i] = (uint8_t)(0x30 + (drawn++ * 7 + i * 13) % 90);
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
    store_state state;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_account_store* accounts;
    lantern_save_store* saves;
    lantern_server* server;
} rig;

typedef enum store_kind
{
    STORE_NONE,
    STORE_CALLBACKS,
    STORE_MEMORY
} store_kind;

/* mira holds the scopes saves and admin, noor saves, ines the library alone. `limits`: the small ones of an
 * upload test. */
static bool rig_open(rig* r, store_kind kind, bool encrypted, uint64_t chunk)
{
    memset(r, 0, sizeof(*r));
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
    static const char* const with_saves[]     = { "library", "saves" };
    static const char* const with_admin[]     = { "library", "saves", "admin" };
    static const char* const library_only[]   = { "library" };
    lantern_account_info mira                 = LANTERN_INIT(lantern_account_info);
    mira.name                                 = "mira";
    mira.scopes                               = with_admin;
    mira.scope_count                          = 3;
    lantern_account_info noor                 = LANTERN_INIT(lantern_account_info);
    noor.name                                 = "noor";
    noor.scopes                               = with_saves;
    noor.scope_count                          = 2;
    lantern_account_info ines                 = LANTERN_INIT(lantern_account_info);
    ines.name                                 = "ines";
    ines.scopes                               = library_only;
    ines.scope_count                          = 1;
    const lantern_str device                  = { "Phone", 5 };
    const lantern_str mira_token              = { MIRA, strlen(MIRA) };
    const lantern_str noor_token              = { NOOR, strlen(NOOR) };
    const lantern_str ines_token              = { INES, strlen(INES) };
    const lantern_str mira_name               = { "mira", 4 };
    const lantern_str noor_name               = { "noor", 4 };
    const lantern_str ines_name               = { "ines", 4 };
    lantern_server_options options            = LANTERN_INIT(lantern_server_options);
    options.uid                               = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                              = "Frostline shelf";
    options.base                              = BASE;
    options.cors_origins                      = origins;
    options.cors_origin_count                 = 1;
    options.save_chunk                        = chunk;
    options.no_encrypted_saves                = !encrypted;
    lantern_save_callbacks store              = LANTERN_INIT(lantern_save_callbacks);
    store.user                                = &r->state;
    store.saves                               = cb_saves;
    store.archive                             = cb_archive;
    store.drop                                = cb_drop;
    store.open_upload                         = cb_open_upload;
    store.upload                              = cb_upload;
    store.uploads                             = cb_uploads;
    store.append                              = cb_append;
    store.truncate                            = cb_truncate;
    store.upload_state                        = cb_upload_state;
    store.keep_upload                         = cb_keep_upload;
    store.abandon                             = cb_abandon;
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
        && CHECK_CALL(lantern_account_store_add_account(r->accounts, &ines, &error), LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, mira_token, mira_name, device, with_admin,
                          3, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, noor_token, noor_name, device, with_saves,
                          2, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error)
        && CHECK_CALL(lantern_account_store_add_token(r->accounts, ines_token, ines_name, device,
                          library_only, 1, NULL, 1800000000, NULL, &error),
            LANTERN_OK, &error);
    if (!built)
        return false;
    if (kind == STORE_CALLBACKS)
        built = CHECK_CALL(
            lantern_save_store_create(&store, &r->allocator, &r->saves, &error), LANTERN_OK, &error);
    else if (kind == STORE_MEMORY)
        built = CHECK_CALL(
            lantern_save_store_create_memory(&r->allocator, &r->saves, &error), LANTERN_OK, &error);
    options.accounts = r->accounts;
    options.saves    = r->saves;
    return built
        && CHECK_CALL(lantern_server_create(
                          &options, r->library, r->random, r->clock, &r->allocator, &r->server, &error),
            LANTERN_OK, &error);
}

static void rig_close(rig* r)
{
    lantern_server_free(r->server);
    lantern_save_store_free(r->saves);
    lantern_account_store_free(r->accounts);
    lantern_library_free(r->library);
    lantern_clock_free(r->clock);
    lantern_random_free(r->random);
    CHECK(r->counter.live == 0);
    CHECK(r->counter.bytes == 0);
}

/* `sha-256=:BASE64:` of some bytes (§ 2.2's Content-Digest) */
static void content_digest(const uint8_t* bytes, size_t size, char* out, size_t out_size)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t hash[32];
    lantern_sha256(bytes, size, hash);
    char text[48];
    size_t at = 0;
    for (size_t i = 0; i < 32; i += 3)
    {
        const uint32_t a = hash[i];
        const uint32_t b = i + 1 < 32 ? hash[i + 1] : 0;
        const uint32_t c = i + 2 < 32 ? hash[i + 2] : 0;
        const uint32_t v = (a << 16) | (b << 8) | c;
        text[at++]       = table[(v >> 18) & 63];
        text[at++]       = table[(v >> 12) & 63];
        text[at++]       = i + 1 < 32 ? table[(v >> 6) & 63] : '=';
        text[at++]       = i + 2 < 32 ? table[v & 63] : '=';
    }
    text[at] = '\0';
    snprintf(out, out_size, "sha-256=:%s:", text);
}

static void hex_digest(const uint8_t* bytes, size_t size, char* out)
{
    uint8_t hash[32];
    lantern_sha256(bytes, size, hash);
    for (size_t i = 0; i < 32; ++i)
        snprintf(out + i * 2, 3, "%02x", hash[i]);
}

typedef struct header_pair
{
    const char* name;
    const char* value;
} header_pair;

static lantern_status ask(const rig* r, const char* method, const char* target, const char* token,
    const header_pair* extra, size_t extra_count, const uint8_t* body, size_t body_size,
    lantern_server_response** out)
{
    lantern_header headers[8];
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
    headers[count].name.data  = "Lantern-Platform";
    headers[count].name.size  = strlen("Lantern-Platform");
    headers[count].value.data = "switch";
    headers[count].value.size = strlen("switch");
    ++count;
    for (size_t i = 0; i < extra_count && count < 8; ++i, ++count)
    {
        headers[count].name.data  = extra[i].name;
        headers[count].name.size  = strlen(extra[i].name);
        headers[count].value.data = extra[i].value;
        headers[count].value.size = strlen(extra[i].value);
    }
    lantern_server_request request = LANTERN_INIT(lantern_server_request);
    request.method.data            = method;
    request.method.size            = strlen(method);
    request.target.data            = target;
    request.target.size            = strlen(target);
    request.headers                = headers;
    request.header_count           = count;
    request.body                   = body;
    request.body_size              = body_size;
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

/* A string member of a response's body, copied (`"name":"` and what follows up to the quote) */
static bool member_of(const lantern_server_response* response, const char* name, char* out, size_t size)
{
    char key[40];
    snprintf(key, sizeof(key), "\"%s\":\"", name);
    const lantern_str body = lantern_server_response_body(response);
    const char* at         = body.data == NULL ? NULL : strstr(body.data, key);
    if (at == NULL)
        return false;
    at += strlen(key);
    const char* end = strchr(at, '"');
    if (end == NULL || (size_t)(end - at) >= size)
        return false;
    memcpy(out, at, (size_t)(end - at));
    out[end - at] = '\0';
    return true;
}

/* The status of a request without a body, its answer freed */
static int status_of(const rig* r, const char* method, const char* target, const char* token)
{
    lantern_server_response* response = NULL;
    if (ask(r, method, target, token, NULL, 0, NULL, 0, &response) != LANTERN_OK)
        return -1;
    const int status = lantern_server_response_status(response);
    lantern_server_response_free(response);
    return status;
}

/* Whether the answer's file is exactly `expected`: read through the library's reader, as an HTTP server would
 */
static bool file_is(lantern_server_response* response, const uint8_t* expected, size_t size)
{
    uint64_t length = 0;
    if (!lantern_server_response_file(response, &length) || length != size)
        return false;
    uint8_t out[4096];
    if (size > sizeof(out))
        return false;
    size_t got          = 0;
    lantern_error error = LANTERN_INIT(lantern_error);
    if (lantern_server_response_read_file(response, 0, out, sizeof(out), &got, &error) != LANTERN_OK)
        return false;
    return got == size && memcmp(out, expected, size) == 0;
}

/* A zip's first bytes and `size` bytes in all */
static void make_zip(uint8_t* out, size_t size, uint8_t fill)
{
    memset(out, fill, size);
    memcpy(out, "PK\x03\x04", 4);
}

/* The header of an encrypted backup (§ 9.4): LTNE2E01, the key id's 8 bytes (0A1B2C3D4E5F6071), then more */
static void make_sealed(uint8_t* out, size_t size)
{
    static const uint8_t key_id[8] = { 0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60, 0x71 };
    memset(out, 0x5A, size);
    memcpy(out, "LTNE2E01", 8);
    memcpy(out + 8, key_id, 8);
}

#define KEY_ID "0a1b2c3d4e5f6071"

static lantern_server_response* send_save(
    const rig* r, const uint8_t* bytes, size_t size, const char* token, const char* encryption)
{
    char digest[96];
    content_digest(bytes, size, digest, sizeof(digest));
    header_pair extra[4]
        = { { "Content-Type", encryption != NULL ? "application/octet-stream" : "application/zip" },
              { "Content-Digest", digest }, { "Lantern-Save-Kind", "account" } };
    size_t count = 3;
    if (encryption != NULL)
        extra[count++] = (header_pair) { "Lantern-Save-Encryption", encryption };
    lantern_server_response* response = NULL;
    if (ask(r, "POST", BASE "/v1/saves/" LAMP, token, extra, count, bytes, size, &response) != LANTERN_OK)
        return NULL;
    return response;
}

static void exercise_a_store(rig* r)
{
    uint8_t archive[3000];
    make_zip(archive, sizeof(archive), 'a');
    lantern_server_response* response = NULL;
    /* Nothing kept yet; an account without the scope has no saves */
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/saves", NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(body_has(response, "\"saves\":[]"));
    lantern_server_response_free(response);
    CHECK(status_of(r, "GET", BASE "/v1/saves", INES) == 403);
    CHECK(status_of(r, "GET", BASE "/v1/saves", NULL) != 200);
    /* A save in one request: kept, with its fields */
    response = send_save(r, archive, sizeof(archive), NOOR, NULL);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"kind\":\"account\""));
    CHECK(body_has(response, "\"title_id\":\"" LAMP "\""));
    char save_id[64];
    CHECK(member_of(response, "save_id", save_id, sizeof(save_id)));
    lantern_server_response_free(response);
    /* Listed for its account only, read back whole and by a range, then removed */
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/saves", NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(body_has(response, save_id));
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/saves", MIRA, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(body_has(response, "\"saves\":[]"));
    lantern_server_response_free(response);
    char target[200];
    snprintf(target, sizeof(target), BASE "/v1/saves/" LAMP "/%s", save_id);
    REQUIRE_STATUS(ask(r, "GET", target, NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 200);
    CHECK(file_is(response, archive, sizeof(archive)));
    lantern_server_response_free(response);
    const header_pair range[1] = { { "Range", "bytes=0-3" } };
    REQUIRE_STATUS(ask(r, "GET", target, NOOR, range, 1, NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 206);
    lantern_server_response_free(response);
    CHECK(status_of(r, "GET", target, MIRA) == 404);
    CHECK(status_of(r, "DELETE", target, MIRA) == 404);
    CHECK(status_of(r, "DELETE", target, NOOR) == 204);
    CHECK(status_of(r, "DELETE", target, NOOR) == 404);
    CHECK(status_of(r, "GET", target, NOOR) == 404);
    /* A save whose digest is not its bytes' is refused and nothing is kept */
    header_pair wrong[2] = { { "Content-Type", "application/zip" },
        { "Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:" } };
    REQUIRE_STATUS(
        ask(r, "POST", BASE "/v1/saves/" LAMP, NOOR, wrong, 2, archive, sizeof(archive), &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 422);
    lantern_server_response_free(response);
    REQUIRE_STATUS(ask(r, "GET", BASE "/v1/saves", NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(body_has(response, "\"saves\":[]"));
    lantern_server_response_free(response);
}

/* An upload in chunks of 400 bytes: opened, resumed from where it stands, cut by a wrong digest, finished */
static void exercise_an_upload(rig* r)
{
    uint8_t archive[1000];
    make_zip(archive, sizeof(archive), 'q');
    char hex[65];
    hex_digest(archive, sizeof(archive), hex);
    char open_body[200];
    snprintf(open_body, sizeof(open_body),
        "{\"schema\":1,\"size\":%zu,\"sha256\":\"%s\",\"kind\":\"device\"}", sizeof(archive), hex);
    const header_pair json[1]         = { { "Content-Type", "application/json" } };
    lantern_server_response* response = NULL;
    REQUIRE_STATUS(ask(r, "POST", BASE "/v1/saves/" LAMP "/uploads", NOOR, json, 1, (const uint8_t*)open_body,
                       strlen(open_body), &response),
        LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"chunk_size\":400"));
    char address[160];
    REQUIRE(member_of(response, "upload", address, sizeof(address)));
    lantern_server_response_free(response);

    /* Where it stands: nothing, then 400 once the first chunk is in */
    REQUIRE_STATUS(ask(r, "HEAD", address, NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 204);
    lantern_server_response_free(response);
    char digest[96];
    content_digest(archive, 400, digest, sizeof(digest));
    header_pair chunk[3] = { { "Content-Type", "application/offset+octet-stream" }, { "Upload-Offset", "0" },
        { "Content-Digest", digest } };
    REQUIRE_STATUS(ask(r, "PATCH", address, NOOR, chunk, 3, archive, 400, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 204);
    lantern_server_response_free(response);
    /* Another offset than the server's is a conflict; another account sees nothing */
    chunk[1].value = "5";
    REQUIRE_STATUS(ask(r, "PATCH", address, NOOR, chunk, 2, archive, 100, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 409);
    lantern_server_response_free(response);
    CHECK(status_of(r, "HEAD", address, MIRA) == 404);
    /* A chunk with the digest of another is refused whole */
    chunk[1].value     = "400";
    header_pair bad[3] = { chunk[0], chunk[1],
        { "Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:" } };
    REQUIRE_STATUS(ask(r, "PATCH", address, NOOR, bad, 3, archive + 400, 400, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 422);
    lantern_server_response_free(response);
    /* The rest, in two chunks; the last one ends it, and the backup is kept with its bytes */
    REQUIRE_STATUS(ask(r, "PATCH", address, NOOR, chunk, 2, archive + 400, 400, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 204);
    lantern_server_response_free(response);
    chunk[1].value = "800";
    REQUIRE_STATUS(ask(r, "PATCH", address, NOOR, chunk, 2, archive + 800, 200, &response), LANTERN_OK);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"kind\":\"device\""));
    char save_id[64];
    CHECK(member_of(response, "save_id", save_id, sizeof(save_id)));
    lantern_server_response_free(response);
    CHECK(status_of(r, "HEAD", address, NOOR) == 404);
    char target[200];
    snprintf(target, sizeof(target), BASE "/v1/saves/" LAMP "/%s", save_id);
    REQUIRE_STATUS(ask(r, "GET", target, NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(file_is(response, archive, sizeof(archive)));
    lantern_server_response_free(response);
    CHECK(status_of(r, "DELETE", target, NOOR) == 204);
}

static void an_encrypted_backup_is_kept_as_sent(rig* r)
{
    uint8_t sealed[900];
    make_sealed(sealed, sizeof(sealed));
    lantern_server_response* response
        = send_save(r, sealed, sizeof(sealed), NOOR, "lantern-save-e2e-1; key_id=" KEY_ID);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 201);
    CHECK(body_has(response, "\"scheme\":\"lantern-save-e2e-1\""));
    CHECK(body_has(response, "\"key_id\":\"" KEY_ID "\""));
    char save_id[64];
    CHECK(member_of(response, "save_id", save_id, sizeof(save_id)));
    lantern_server_response_free(response);
    char target[200];
    snprintf(target, sizeof(target), BASE "/v1/saves/" LAMP "/%s", save_id);
    REQUIRE_STATUS(ask(r, "GET", target, NOOR, NULL, 0, NULL, 0, &response), LANTERN_OK);
    CHECK(file_is(response, sealed, sizeof(sealed)));
    lantern_server_response_free(response);
    /* A header that names another key than the archive's is refused */
    response = send_save(r, sealed, sizeof(sealed), NOOR, "lantern-save-e2e-1; key_id=ffffffffffffffff");
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 400);
    lantern_server_response_free(response);
    CHECK(status_of(r, "DELETE", target, NOOR) == 204);
}

static void the_apps_callbacks_keep_the_backups(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS, true, 400));
    exercise_a_store(&r);
    exercise_an_upload(&r);
    an_encrypted_backup_is_kept_as_sent(&r);
    CHECK(r.state.opened >= 3); /* every save goes through an upload, one request or not */
    CHECK(r.state.appended >= 3);
    CHECK(r.state.kept >= 3); /* the save in one request, the upload, the encrypted one */
    CHECK(r.state.dropped == 3);
    /* A backup left: deleting the account erases it (§ 5.7) */
    uint8_t archive[100];
    make_zip(archive, sizeof(archive), 'b');
    lantern_server_response* response = send_save(&r, archive, sizeof(archive), NOOR, NULL);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 201);
    lantern_server_response_free(response);
    CHECK(status_of(&r, "DELETE", BASE "/v1/admin/users/noor?confirm=noor", MIRA) == 204);
    CHECK(r.state.forgotten == 1);
    int left = 0;
    for (size_t i = 0; i < SAVES_MAX; ++i)
        left += r.state.saves[i].used ? 1 : 0;
    CHECK(left == 0);
    rig_close(&r);
    CHECK(r.state.released == 1);
}

static void the_librarys_own_store_keeps_them_in_memory(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY, true, 400));
    exercise_a_store(&r);
    exercise_an_upload(&r);
    an_encrypted_backup_is_kept_as_sent(&r);
    rig_close(&r);
}

static void a_server_that_keeps_no_encrypted_backup_refuses_one(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_MEMORY, false, 0));
    uint8_t sealed[900];
    make_sealed(sealed, sizeof(sealed));
    lantern_server_response* response
        = send_save(&r, sealed, sizeof(sealed), NOOR, "lantern-save-e2e-1; key_id=" KEY_ID);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 400);
    lantern_server_response_free(response);
    /* A plain one is kept */
    uint8_t archive[100];
    make_zip(archive, sizeof(archive), 'c');
    response = send_save(&r, archive, sizeof(archive), NOOR, NULL);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 201);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void a_server_without_a_store_offers_none(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_NONE, true, 0));
    CHECK(status_of(&r, "GET", BASE "/v1/saves", MIRA) == 404);
    uint8_t archive[100];
    make_zip(archive, sizeof(archive), 'd');
    lantern_server_response* response = send_save(&r, archive, sizeof(archive), MIRA, NULL);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 404);
    lantern_server_response_free(response);
    rig_close(&r);
}

static void saves_need_accounts(void)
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
    lantern_save_store* saves                 = NULL;
    lantern_server* server                    = NULL;
    REQUIRE_CALL(lantern_random_create(&random_callbacks, &allocator, &random, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_clock_create(&clock_callbacks, &allocator, &clock, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_library_create(&callbacks, &allocator, &library, &error), LANTERN_OK, &error);
    REQUIRE_CALL(lantern_save_store_create_memory(&allocator, &saves, &error), LANTERN_OK, &error);
    lantern_server_options options = LANTERN_INIT(lantern_server_options);
    options.uid                    = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
    options.name                   = "Frostline shelf";
    options.saves                  = saves;
    CHECK_STATUS(lantern_server_create(&options, library, random, clock, &allocator, &server, &error),
        LANTERN_ERROR_USAGE);
    CHECK(server == NULL);
    lantern_save_store_free(saves);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    CHECK(counter.live == 0);
}

static void a_store_of_callbacks_must_be_complete(void)
{
    counting_allocator counter   = { 0, 0, 0 };
    lantern_allocator allocator  = counting_allocator_make(&counter);
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_save_store* store    = (lantern_save_store*)&counter;
    lantern_save_callbacks given = LANTERN_INIT(lantern_save_callbacks);
    given.saves                  = cb_saves;
    CHECK_STATUS(lantern_save_store_create(&given, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK(store == NULL);
    CHECK_STATUS(lantern_save_store_create(NULL, &allocator, &store, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_save_store_create_memory(&allocator, NULL, &error), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_save_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    CHECK_STATUS(lantern_upload_sink_add(NULL, NULL), LANTERN_ERROR_USAGE);
    lantern_save_store_free(NULL);
    CHECK(counter.live == 0);
}

static void a_failing_callback_is_a_500(void)
{
    rig r;
    REQUIRE(rig_open(&r, STORE_CALLBACKS, true, 0));
    r.state.failing = LANTERN_ERROR_LIMIT;
    CHECK(status_of(&r, "GET", BASE "/v1/saves", NOOR) == 500);
    uint8_t archive[100];
    make_zip(archive, sizeof(archive), 'e');
    lantern_server_response* response = send_save(&r, archive, sizeof(archive), NOOR, NULL);
    REQUIRE(response != NULL);
    CHECK(lantern_server_response_status(response) == 500);
    lantern_server_response_free(response);
    r.state.failing = LANTERN_OK;
    CHECK(status_of(&r, "GET", BASE "/v1/saves", NOOR) == 200);
    rig_close(&r);
}

const test_case saves_server_tests[] = {
    { "saves: the app's callbacks keep them", the_apps_callbacks_keep_the_backups },
    { "saves: the library's own store keeps them in memory", the_librarys_own_store_keeps_them_in_memory },
    { "saves: no_encrypted_saves refuses an encrypted backup",
        a_server_that_keeps_no_encrypted_backup_refuses_one },
    { "saves: a server without a store offers none", a_server_without_a_store_offers_none },
    { "saves: need accounts", saves_need_accounts },
    { "saves: a store of callbacks must be complete", a_store_of_callbacks_must_be_complete },
    { "saves: a failing callback is a 500", a_failing_callback_is_a_500 },
};
const size_t saves_server_test_count = sizeof(saves_server_tests) / sizeof(saves_server_tests[0]);
