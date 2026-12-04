/* The server of the C API over a small fictional library, for a look and for
 * the conformance run:
 *
 *     lantern_c_demo_server [port]
 *     python3 spec/conformance/run.py http://127.0.0.1:PORT/ --origin https://app.example.org
 *
 * The same library written as a static library (SPEC.md § 21), as plain
 * files for a web host, a USB key or an SD card, with no server at all:
 *
 *     lantern_c_demo_server --export OUT [--page-size N]
 *     python3 spec/conformance/run.py --static OUT
 *
 * It serves Lantern Core, anonymously (the handshake, the platforms, the apps
 * with their filters, sorts and pages, what a device is missing, and the
 * files with their ranges), as `lantern.h` offers it: the library is this
 * file's callbacks, and the HTTP server a few lines of POSIX sockets, one
 * thread per connection, which only read the request, give it to
 * lantern_server_handle() and send what it answers. Plain HTTP on 127.0.0.1;
 * it prints its URL and serves until it is stopped. No port, or 0: a free one.
 *
 * The games do not exist: the packages' bytes are made from their names, the
 * same each run, and are no real game's. */
#define _POSIX_C_SOURCE 200809L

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

static lantern_status library_platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)user;
    (void)error;
    lantern_status status = lantern_platform_sink_add(sink, "switch");
    if (status == LANTERN_OK)
        status = lantern_platform_sink_add(sink, "android");
    return status;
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
        const demo_app* app     = &apps[i];
        lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
        entry.id                = packages[i].id;
        entry.platform          = app->platform;
        entry.title_id          = app->title_id;
        entry.app_id            = app->app_id;
        entry.type              = app->type;
        entry.version_code      = app->version_code;
        entry.version_name      = app->version_name;
        entry.name              = app->name;
        entry.size              = app->size;
        entry.format            = app->format;
        entry.requires_         = app->requires_count > 0 ? app->requires_ : NULL;
        entry.requires_count    = app->requires_count;
        entry.includes          = app->has_include ? &app->include : NULL;
        entry.include_count     = app->has_include ? 1 : 0;
        memcpy(entry.sha256, packages[i].sha256, sizeof(entry.sha256));
        entry.added                 = app->added;
        entry.file_name             = packages[i].file_name;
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
    return LANTERN_OK; /* nothing under that name: a 404 */
}

static int64_t clock_now(void* user)
{
    (void)user;
    return (int64_t)time(NULL);
}

/* ------------------------------------------------------------------ HTTP */

#define MAX_HEAD 65536
#define MAX_HEADERS 64

static volatile sig_atomic_t stopping;
static atomic_int active; /* the connections being served */
static lantern_server* server;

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
        if (lantern_server_response_file(response, &length))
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
    if (lantern_server_handle(server, &request, &response, &error) == LANTERN_OK)
    {
        send_response(fd, response, strcmp(method, "HEAD") == 0);
        lantern_server_response_free(response);
    }
    else
    {
        fprintf(stderr, "demo server: %s\n", error.detail);
        send_plain(fd, 500, "Internal Server Error");
    }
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

static void serve(int listener)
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
        conn->fd = fd;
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

static int fail_with(const char* what, const lantern_error* error)
{
    fprintf(stderr, "demo server: %s: %s\n", what, error->detail);
    return 1;
}

/* ---------------------------------------------------- A static library */

/* A folder as the static library's sink (lantern_static_sink_callbacks): a
 * file is written under a temporary name and renamed when it ends, so that
 * a reader of the folder never sees half a file. */
typedef struct folder_sink
{
    char root[1024];
    char target[1280]; /* the file being written, and the name it is written under */
    char temporary[1296];
    FILE* file;
} folder_sink;

static lantern_status folder_error(lantern_error* error, const char* what)
{
    snprintf(error->detail, sizeof(error->detail), "%s: %s", what, strerror(errno));
    return LANTERN_ERROR_STORAGE;
}

static bool join_path(char* out, size_t size, const char* root, const char* path)
{
    const int length = snprintf(out, size, "%s/%s", root, path);
    return length > 0 && (size_t)length < size;
}

static lantern_status folder_read_handshake(
    void* user, lantern_static_handshake_sink* sink, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "lantern.json"))
        return folder_error(error, "the folder's name is too long");
    FILE* file = fopen(path, "rb");
    if (file == NULL)
        return LANTERN_OK; /* none */
    size_t size    = 0;
    size_t reserve = 4096;
    uint8_t* bytes = malloc(reserve);
    for (size_t got; bytes != NULL && (got = fread(bytes + size, 1, reserve - size, file)) > 0;)
    {
        size += got;
        if (size == reserve)
        {
            uint8_t* larger = realloc(bytes, reserve * 2);
            if (larger == NULL)
            {
                free(bytes);
                bytes = NULL;
                break;
            }
            bytes = larger;
            reserve *= 2;
        }
    }
    fclose(file);
    if (bytes == NULL)
        return LANTERN_ERROR_MEMORY;
    const lantern_status status = lantern_static_handshake_sink_set(sink, bytes, size);
    free(bytes);
    return status;
}

static lantern_status folder_has_tree(void* user, bool* present, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "v1"))
        return folder_error(error, "the folder's name is too long");
    const int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    *present     = fd >= 0;
    if (fd >= 0)
        close(fd);
    return LANTERN_OK;
}

/* Removes `name` of the folder `parent` (AT_FDCWD: of the working folder), and what it holds. Nothing is
 * checked before it is opened: a folder is opened without following a link, and what is not one is unlinked.
 */
static int remove_all(int parent, const char* name)
{
    const int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
    {
        if (errno == ENOENT)
            return 0;
        return unlinkat(parent, name, 0);
    }
    DIR* directory = fdopendir(fd);
    if (directory == NULL)
    {
        close(fd);
        return -1;
    }
    struct dirent* entry;
    int failed = 0;
    while (!failed && (entry = readdir(directory)) != NULL)
    {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
            failed = remove_all(fd, entry->d_name) != 0;
    }
    closedir(directory);
    return failed || unlinkat(parent, name, AT_REMOVEDIR) != 0 ? -1 : 0;
}

static lantern_status folder_remove_tree(void* user, lantern_error* error)
{
    const folder_sink* folder = user;
    char path[1280];
    if (!join_path(path, sizeof(path), folder->root, "v1"))
        return folder_error(error, "the folder's name is too long");
    return remove_all(AT_FDCWD, path) == 0 ? LANTERN_OK : folder_error(error, "cannot remove v1/");
}

static bool make_folders(char* path)
{
    for (char* slash = strchr(path + 1, '/'); slash != NULL; slash = strchr(slash + 1, '/'))
    {
        *slash         = '\0';
        const int made = mkdir(path, 0777);
        *slash         = '/';
        if (made != 0 && errno != EEXIST)
            return false;
    }
    return true;
}

static lantern_status folder_begin(void* user, lantern_str path, lantern_error* error)
{
    folder_sink* folder = user;
    if (path.size == 0 || !join_path(folder->target, sizeof(folder->target), folder->root, path.data)
        || snprintf(folder->temporary, sizeof(folder->temporary), "%s.part", folder->target)
            >= (int)sizeof(folder->temporary))
        return folder_error(error, "the file's name is too long");
    if (!make_folders(folder->target))
        return folder_error(error, "cannot make the folders");
    folder->file = fopen(folder->temporary, "wb");
    return folder->file != NULL ? LANTERN_OK : folder_error(error, "cannot write the file");
}

static lantern_status folder_append(void* user, const uint8_t* bytes, size_t size, lantern_error* error)
{
    folder_sink* folder = user;
    if (folder->file == NULL)
        return folder_error(error, "no file is open");
    return size == 0 || fwrite(bytes, 1, size, folder->file) == size ? LANTERN_OK
                                                                     : folder_error(error, "cannot write");
}

static lantern_status folder_end(void* user, bool keep, lantern_error* error)
{
    folder_sink* folder = user;
    if (folder->file == NULL)
        return folder_error(error, "no file is open");
    const bool flushed = fclose(folder->file) == 0;
    folder->file       = NULL;
    if (!keep || !flushed)
    {
        unlink(folder->temporary);
        return flushed ? LANTERN_OK : folder_error(error, "cannot write");
    }
    return rename(folder->temporary, folder->target) == 0 ? LANTERN_OK : folder_error(error, "cannot rename");
}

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
    if (argc >= 3 && strcmp(argv[1], "--export") == 0)
    {
        export_to = argv[2];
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
    else if (argc > 2)
    {
        fprintf(stderr, "usage: lantern_c_demo_server [port]\n");
        return 2;
    }
    if (argc == 2)
    {
        char* end        = NULL;
        const long given = strtol(argv[1], &end, 10);
        if (end == argv[1] || *end != '\0' || given < 0 || given > 65535)
        {
            fprintf(stderr, "usage: lantern_c_demo_server [port]\n");
            return 2;
        }
        port = (unsigned)given;
    }
    if (!make_packages())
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
    if (lantern_server_create(&options, library, random, clock, NULL, &server, &error) != LANTERN_OK)
        return fail_with("server", &error);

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
    serve(listener);
    close(listener);
    /* The connections being served finish first: they use the server */
    for (int waited = 0; atomic_load(&active) > 0 && waited < 100; ++waited)
    {
        struct timespec pause = { 0, 50 * 1000 * 1000 };
        nanosleep(&pause, NULL);
    }
    lantern_server_free(server);
    lantern_library_free(library);
    lantern_clock_free(clock);
    lantern_random_free(random);
    return 0;
}
