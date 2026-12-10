/*
 * Lantern's C API: a thin, stable C ABI over the C++23 client library
 * (cpp/), for Swift, Kotlin (through JNI) and any language with a C FFI.
 * It follows the specification's draft 0.5 (SPEC.md).
 *
 * C11 or later, and C++ (extern "C"). The rules every function keeps, which
 * c/README.md explains at length:
 *
 * - Errors: a function that can fail returns a lantern_status, LANTERN_OK
 *   (0) or a negative LANTERN_ERROR_*; its last argument, a lantern_error*
 *   the caller may leave NULL, then says what went wrong (the problem+json
 *   of SPEC.md § 12 when the server sent one). LANTERN_ABSENT (1) is not an
 *   error: a document of a newer `schema` than this library reads (§ 3.2),
 *   for which *out is NULL.
 * - Strings given to the library are UTF-8 and NUL-terminated (`const
 *   char*`; NULL is the empty string), unless a size goes with them. Strings
 *   the library gives are lantern_str, UTF-8 with their size, and always
 *   NUL-terminated at data[size] too (data is never NULL); they are
 *   borrowed from the object they come from and live as long as it does.
 * - Ownership: a function that gives an object through an `**out`
 *   argument gives it to the caller, who frees it with the matching
 *   lantern_*_free() (each accepts NULL). Every other pointer the library
 *   gives (a `const T*` result, a lantern_str) is borrowed from the object
 *   it was asked of. Objects the caller passes in (a transport, a store, a
 *   trust…) are borrowed by the library and must outlive what holds them.
 * - Memory: every allocation goes through the lantern_allocator the caller
 *   gives, or the C++ default resource (operator new) when it gives none.
 * - Structs passed by pointer begin with `size_t struct_size`, which the
 *   caller sets to sizeof the struct it was compiled with (LANTERN_INIT
 *   does): a later version only appends members, and reads or writes no
 *   further than struct_size. Structs passed in arrays (lantern_header,
 *   lantern_installed_app…) are frozen: a change makes a new one.
 * - Threads: a lantern_client is used by one thread at a time; see
 *   c/README.md.
 */
#ifndef LANTERN_LANTERN_H
#define LANTERN_LANTERN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* x-release-please-start-version: release-please writes the SDK's version below (RELEASING.md) */

/* Versions. LANTERN_C_API_VERSION goes up by one with each release that
 * adds to the API (functions, members appended to a struct, constants);
 * nothing is ever removed or changed while LANTERN_C_ABI_VERSION, the
 * shared library's SONAME version, stays the same. */
#define LANTERN_C_API_VERSION 21
#define LANTERN_C_ABI_VERSION 1
#define LANTERN_VERSION_STRING "0.5.0"
#define LANTERN_SPEC_DRAFT "0.11"

/* x-release-please-end */

/* LANTERN_API marks what the library exports, and nothing else is. A
 * program that links the static library on Windows defines
 * LANTERN_C_STATIC (CMake's Lantern::c_static does). */
#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(LANTERN_C_BUILD)
#define LANTERN_API __declspec(dllexport)
#elif defined(LANTERN_C_STATIC)
#define LANTERN_API
#else
#define LANTERN_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define LANTERN_API __attribute__((visibility("default")))
#else
#define LANTERN_API
#endif

/* A struct of this API with its struct_size set and everything else zero
 * (the defaults): `lantern_client_config config = LANTERN_INIT(lantern_client_config);` */
// clang-format off
#if defined(__cplusplus)
#define LANTERN_INIT(type) ([] { type value_ {}; value_.struct_size = sizeof(type); return value_; }())
#else
#define LANTERN_INIT(type) ((type) { .struct_size = sizeof(type) })
#endif
// clang-format on

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- Basics */

/* The API version the library was built with: an app compiled against a
 * header of version N checks lantern_version() >= N before it calls what
 * version N added. */
LANTERN_API uint32_t lantern_version(void);
/* "0.5.0", and "0.5", the specification's draft it follows. */
LANTERN_API const char* lantern_version_string(void);
LANTERN_API const char* lantern_spec_draft(void);

/* A string the library gives: UTF-8, `size` bytes, NUL-terminated at
 * data[size], borrowed. */
typedef struct lantern_str
{
    const char* data;
    size_t size;
} lantern_str;

/* What a function returns. */
typedef int32_t lantern_status;
enum
{
    LANTERN_OK = 0,
    /* A document of a newer `schema` (SPEC.md § 3.2): *out is NULL, not an error. */
    LANTERN_ABSENT = 1,
    /* The server answered with an error status (problem+json, § 12). */
    LANTERN_ERROR_PROTOCOL = -1,
    /* The request did not reach the server, or its answer was cut. */
    LANTERN_ERROR_TRANSPORT = -2,
    /* A document or header the protocol does not allow. */
    LANTERN_ERROR_INVALID_RESPONSE = -3,
    /* Beyond § 13's limits, or the app's lower ones. */
    LANTERN_ERROR_LIMIT = -4,
    /* A size or SHA-256 that does not match: the download is refused. */
    LANTERN_ERROR_INTEGRITY = -5,
    /* A homebrew signature that does not verify, or a changed key. */
    LANTERN_ERROR_SIGNATURE = -6,
    /* A manifest, path or package the client must refuse (§ 8.3, § 8.6),
     * or a server key that is not the one pinned (§ 5.3). */
    LANTERN_ERROR_REFUSED = -7,
    /* A family the server does not offer, a platform with no profile, a
     * transport this build does not have. */
    LANTERN_ERROR_UNSUPPORTED = -8,
    /* An argument the protocol, or this API, does not allow. */
    LANTERN_ERROR_USAGE = -9,
    /* The app's sink, key store or credential store failed. */
    LANTERN_ERROR_STORAGE = -10,
    /* The memory budget (lantern_limits.max_memory) is spent. */
    LANTERN_ERROR_MEMORY = -11
};
/* "ok", "absent", "protocol", "transport"…; "" for another value. */
LANTERN_API const char* lantern_status_name(lantern_status status);

/* The error codes of SPEC.md § 12. */
typedef int32_t lantern_code;
enum
{
    LANTERN_CODE_NONE               = 0,
    LANTERN_CODE_BAD_REQUEST        = 1,
    LANTERN_CODE_KEY_REQUIRED       = 2,
    LANTERN_CODE_UNAUTHORIZED       = 3,
    LANTERN_CODE_SIGNATURE_REQUIRED = 4,
    LANTERN_CODE_SIGNATURE_INVALID  = 5,
    LANTERN_CODE_SIGNATURE_EXPIRED  = 6,
    LANTERN_CODE_SIGNATURE_REPLAYED = 7,
    LANTERN_CODE_FORBIDDEN          = 8,
    LANTERN_CODE_ACCOUNT_FROZEN     = 9,
    LANTERN_CODE_NOT_FOUND          = 10,
    LANTERN_CODE_CONFLICT           = 11,
    LANTERN_CODE_GONE               = 12,
    LANTERN_CODE_TOO_LARGE          = 13,
    LANTERN_CODE_UNSUPPORTED_SCHEMA = 14,
    LANTERN_CODE_DIGEST_MISMATCH    = 15,
    LANTERN_CODE_SLOW_DOWN          = 16,
    LANTERN_CODE_INTERNAL           = 17,
    LANTERN_CODE_UNAVAILABLE        = 18,
    /* A code of a later version: act on effective_code. */
    LANTERN_CODE_UNKNOWN = 19,
    /* 412: a sync write whose If-Match is not the collection's rev (§ 20.4); since API 2 */
    LANTERN_CODE_PRECONDITION_FAILED = 20
};
/* The code's name as § 12 writes it ("account_frozen"); "" for none. */
LANTERN_API const char* lantern_code_name(lantern_code code);
/* A code from its name; LANTERN_CODE_UNKNOWN for a name § 12 does not have. */
LANTERN_API lantern_code lantern_code_from_name(const char* name);
/* The code an HTTP status implies (§ 12's table). */
LANTERN_API lantern_code lantern_code_for_status(uint16_t status);

/* What went wrong. Fixed-size, nothing to free; the texts are bounded,
 * NUL-terminated and free of control characters, ready to show. */
typedef struct lantern_error
{
    size_t struct_size;
    /* The category: one of LANTERN_ERROR_*. */
    lantern_status status;
    /* The code as the server wrote it (LANTERN_CODE_UNKNOWN for one of a
     * later version, NONE for none or for a local error)… */
    lantern_code code;
    /* …and the one to act on: the server's, or what its status implies. */
    lantern_code effective_code;
    /* The HTTP status, 0 for a local error. */
    uint16_t http_status;
    /* Retry-After in seconds, on a 429 or a 503; 0: none given. */
    uint32_t retry_after;
    /* The code exactly as the server wrote it, unknown ones included. */
    char code_text[33];
    char title[97];
    char detail[201];
} lantern_error;
/* Sets struct_size and clears the rest. */
LANTERN_API void lantern_error_init(lantern_error* error);
/* For a callback of the app (a transport's send, a store's load): sets
 * `status` and `detail` (cut to fit), which the library takes as the
 * error it returns. */
LANTERN_API void lantern_error_set(lantern_error* error, lantern_status status, const char* detail);

/* Where the library's memory comes from. `allocate` returns `size` bytes
 * aligned on `alignment` (a power of two); it must not fail: return NULL
 * and the program ends, as a C++ allocation without exceptions does. The
 * library stays within lantern_limits.max_memory per document read, so an
 * allocator sized for it never runs out first. Both are called from
 * whichever thread uses the objects, so they must be thread-safe when
 * objects live on several threads. The allocator must outlive every object
 * made with it; the library copies the struct. */
typedef struct lantern_allocator
{
    size_t struct_size;
    void* user;
    void* (*allocate)(void* user, size_t size, size_t alignment);
    void (*deallocate)(void* user, void* pointer, size_t size, size_t alignment);
} lantern_allocator;

/* SPEC.md § 13's limits on each document read; zero members keep § 13's
 * (32 MiB, depth 16, 4 KiB strings, 64 MiB of memory). */
typedef struct lantern_limits
{
    size_t struct_size;
    size_t max_document;
    size_t max_depth;
    size_t max_string;
    size_t max_memory;
} lantern_limits;

/* A string the library made, owned by the caller. */
typedef struct lantern_string lantern_string;
LANTERN_API lantern_str lantern_string_view(const lantern_string* string);
LANTERN_API void lantern_string_free(lantern_string* string);

/* A list of strings the library made, owned by the caller. */
typedef struct lantern_strings lantern_strings;
LANTERN_API size_t lantern_strings_count(const lantern_strings* strings);
LANTERN_API lantern_str lantern_strings_at(const lantern_strings* strings, size_t index);
LANTERN_API void lantern_strings_free(lantern_strings* strings);

#ifdef __cplusplus
}
#endif

/* The documents of the protocol (generated from spec/schemas). */
#include "lantern_documents.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------ Digests */

/* SHA-256 of `size` bytes. */
LANTERN_API void lantern_sha256(const uint8_t* bytes, size_t size, uint8_t out[32]);
/* 64 lower-case hex digits and a NUL. */
LANTERN_API void lantern_digest_to_hex(const uint8_t digest[32], char out[65]);
/* Exactly 64 lower-case hex digits (SPEC.md's form); false for anything else. */
LANTERN_API bool lantern_digest_from_hex(const char* hex, uint8_t out[32]);
/* RFC 9530's field (Repr-Digest, Content-Digest): "sha-256=:<base64>:", and a NUL. */
LANTERN_API void lantern_format_digest_field(const uint8_t digest[32], char out[55]);
typedef int32_t lantern_digest_field;
enum
{
    LANTERN_DIGEST_FIELD_SHA256    = 0, /* a well-formed sha-256 member, in *out */
    LANTERN_DIGEST_FIELD_ABSENT    = 1, /* no sha-256 member */
    LANTERN_DIGEST_FIELD_MALFORMED = 2
};
LANTERN_API lantern_digest_field lantern_parse_digest_field(const char* value, uint8_t out[32]);
/* The short fingerprint of § 5.3 and § 8.4, for people: the first 16 hex
 * digits of `digest`, upper case, in groups of 4 ("3F9A 1C07 B2E4 55D0"),
 * and a NUL. Show it for a server's SPKI next to a pairing code. */
LANTERN_API void lantern_short_form(const uint8_t digest[32], char out[20]);

/* ------------------------------------------------- The server's key (§ 5.3) */

/* The SHA-256 of a certificate's SubjectPublicKeyInfo, from its DER or the
 * first CERTIFICATE of a PEM text. */
LANTERN_API lantern_status lantern_spki_sha256(
    const uint8_t* certificate_der, size_t size, uint8_t out[32], lantern_error* error);
LANTERN_API lantern_status lantern_spki_sha256_pem(const char* pem, uint8_t out[32], lantern_error* error);

/* What a TLS transport checks of the certificate a server shows: the CA
 * store, a pin, or, before pairing only, any key, recorded. A transport
 * of the library asks it by itself; an app's own (URLSession, OkHttp)
 * calls lantern_trust_accept_certificate() once per connection. */
typedef struct lantern_trust lantern_trust;
typedef int32_t lantern_trust_mode;
enum
{
    LANTERN_TRUST_CA         = 0,
    LANTERN_TRUST_PINNED     = 1,
    LANTERN_TRUST_UNVERIFIED = 2
};
LANTERN_API lantern_status lantern_trust_create(
    const lantern_allocator* allocator, lantern_trust** out, lantern_error* error);
LANTERN_API void lantern_trust_free(lantern_trust* trust);
LANTERN_API void lantern_trust_require_ca(lantern_trust* trust);
LANTERN_API void lantern_trust_pin(lantern_trust* trust, const uint8_t spki_sha256[32]);
LANTERN_API void lantern_trust_allow_unverified(lantern_trust* trust);
LANTERN_API lantern_trust_mode lantern_trust_get_mode(const lantern_trust* trust);
/* False when there is none. */
LANTERN_API bool lantern_trust_get_pin(const lantern_trust* trust, uint8_t out[32]);
/* The SHA-256 of the SPKI the last connection showed. */
LANTERN_API bool lantern_trust_get_seen(const lantern_trust* trust, uint8_t out[32]);
/* Goes up each time the mode or the pin changes. */
LANTERN_API uint32_t lantern_trust_get_generation(const lantern_trust* trust);
/* True to go on with the connection. */
LANTERN_API bool lantern_trust_accept(
    lantern_trust* trust, const uint8_t* spki_der, size_t size, bool ca_verified);
LANTERN_API bool lantern_trust_accept_certificate(
    lantern_trust* trust, const uint8_t* certificate_der, size_t size, bool ca_verified);

/* What an invitation's link carries (§ 5.5). */
typedef struct lantern_invitation_link
{
    size_t struct_size;
    char code[33];
    /* The whole fingerprint of the server's key, to pin without asking. */
    bool has_spki;
    uint8_t spki[32];
} lantern_invitation_link;
LANTERN_API lantern_status lantern_parse_invitation_link(
    const char* link, lantern_invitation_link* out, lantern_error* error);
LANTERN_API bool lantern_is_pairing_code(const char* code);
LANTERN_API bool lantern_is_invitation_code(const char* code);

/* ---------------------------------------------------- The app's callbacks */

/* Each callback object is made from a struct of function pointers and a
 * `user` context the library passes back; `release`, when set, is called
 * with `user` when the object is freed. Callbacks are called on the thread
 * that called the library, during that call, never later. A callback that
 * fails returns an error status (LANTERN_ERROR_STORAGE, …) and may say why
 * with lantern_error_set() where it is given a lantern_error. */

/* Cryptographic random bytes: SecRandomCopyBytes, SecureRandom,
 * getrandom(), BCryptGenRandom, a console's own generator. */
typedef struct lantern_random_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*fill)(void* user, uint8_t* out, size_t size);
    void (*release)(void* user);
} lantern_random_callbacks;
typedef struct lantern_random lantern_random;
LANTERN_API lantern_status lantern_random_create(const lantern_random_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_random** out, lantern_error* error);
/* The operating system's generator (getrandom/getentropy, arc4random_buf
 * on Apple's systems, BCryptGenRandom on Windows); UNSUPPORTED elsewhere. */
LANTERN_API lantern_status lantern_random_create_system(
    const lantern_allocator* allocator, lantern_random** out, lantern_error* error);
LANTERN_API void lantern_random_free(lantern_random* random);

/* The time a signature is made at, in Unix seconds. */
typedef struct lantern_clock_callbacks
{
    size_t struct_size;
    void* user;
    int64_t (*unix_seconds)(void* user);
    void (*release)(void* user);
} lantern_clock_callbacks;
typedef struct lantern_clock lantern_clock;
LANTERN_API lantern_status lantern_clock_create(const lantern_clock_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_clock** out, lantern_error* error);
LANTERN_API void lantern_clock_free(lantern_clock* clock);

/* What a paired device keeps for a server, by its uid (§ 5): its token, the
 * device key's seed when the token is bound (§ 5.4), the server key pinned
 * (§ 5.3). The token and the seed are secrets: keep them in the keychain
 * or the keystore, never in a log. */
typedef struct lantern_credentials
{
    size_t struct_size;
    lantern_str token;
    bool has_key;
    uint8_t key_seed[32];
    bool has_spki;
    uint8_t spki[32];
} lantern_credentials;
/* Where a store's load() puts what it kept (copied at once). */
typedef struct lantern_credentials_sink lantern_credentials_sink;
/* Lifetime: the sink is valid only inside the load() call that received it.
 * Keeping the pointer after load() returns, or using it from another thread,
 * is undefined behaviour (it points to the library's stack). Same rule for
 * lantern_response and lantern_header_sink below. */
LANTERN_API lantern_status lantern_credentials_sink_set(
    lantern_credentials_sink* sink, const lantern_credentials* credentials);
typedef struct lantern_credential_callbacks
{
    size_t struct_size;
    void* user;
    /* Calls lantern_credentials_sink_set() when something is kept for
     * `uid`; returns LANTERN_OK either way. */
    lantern_status (*load)(void* user, lantern_str uid, lantern_credentials_sink* sink);
    lantern_status (*store)(void* user, lantern_str uid, const lantern_credentials* credentials);
    lantern_status (*erase)(void* user, lantern_str uid);
    void (*release)(void* user);
} lantern_credential_callbacks;
typedef struct lantern_credential_store lantern_credential_store;
LANTERN_API lantern_status lantern_credential_store_create(const lantern_credential_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_credential_store** out, lantern_error* error);
LANTERN_API void lantern_credential_store_free(lantern_credential_store* store);

/* Homebrew key pins (§ 8.4), kept by the app per platform and id. */
typedef struct lantern_pin
{
    bool is_signed; /* false: first installed unsigned */
    uint8_t public_key[32];
} lantern_pin;
typedef struct lantern_pin_callbacks
{
    size_t struct_size;
    void* user;
    /* *found false before the id's first install. */
    lantern_status (*load)(void* user, lantern_str platform, lantern_str id, lantern_pin* out, bool* found);
    lantern_status (*store)(void* user, lantern_str platform, lantern_str id, const lantern_pin* pin);
    void (*release)(void* user);
} lantern_pin_callbacks;
typedef struct lantern_pin_store lantern_pin_store;
LANTERN_API lantern_status lantern_pin_store_create(const lantern_pin_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_pin_store** out, lantern_error* error);
LANTERN_API void lantern_pin_store_free(lantern_pin_store* store);

/* § 3.4: told of each Deprecation a server announces, for the app's log.
 * `deprecation` as sent ("@1793318400"), `sunset` an HTTP date or empty. */
typedef struct lantern_deprecation_callbacks
{
    size_t struct_size;
    void* user;
    void (*deprecated)(void* user, lantern_str url, lantern_str deprecation, lantern_str sunset);
    void (*release)(void* user);
} lantern_deprecation_callbacks;
typedef struct lantern_deprecation_log lantern_deprecation_log;
LANTERN_API lantern_status lantern_deprecation_log_create(const lantern_deprecation_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_deprecation_log** out, lantern_error* error);
LANTERN_API void lantern_deprecation_log_free(lantern_deprecation_log* log);

/* Where a download's bytes go: the app's file, or memory. */
typedef struct lantern_download_callbacks
{
    size_t struct_size;
    void* user;
    /* Appends the next bytes. */
    lantern_status (*write)(void* user, const uint8_t* bytes, size_t size);
    /* The server sends the file from its start again: drop what was written. */
    lantern_status (*restart)(void* user);
    void (*release)(void* user);
} lantern_download_callbacks;
typedef struct lantern_download_sink lantern_download_sink;
LANTERN_API lantern_status lantern_download_sink_create(const lantern_download_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_download_sink** out, lantern_error* error);
LANTERN_API void lantern_download_sink_free(lantern_download_sink* sink);

/* Where a resumable upload reads the archive from (§ 9.3). */
typedef struct lantern_upload_callbacks
{
    size_t struct_size;
    void* user;
    /* Fills out[0..size) with the bytes from `offset` on (never past the end). */
    lantern_status (*read)(void* user, uint64_t offset, uint8_t* out, size_t size);
    void (*release)(void* user);
} lantern_upload_callbacks;
typedef struct lantern_upload_source lantern_upload_source;
LANTERN_API lantern_status lantern_upload_source_create(const lantern_upload_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_upload_source** out, lantern_error* error);
LANTERN_API void lantern_upload_source_free(lantern_upload_source* source);

/* ------------------------------------------------------------ Transport */

/* The library speaks HTTP through a transport: the app's own (URLSession,
 * OkHttp or HttpURLConnection, a console's sockets), or one of the
 * library's, libcurl's or mbedTLS's, when the build has them. */
typedef int32_t lantern_method;
enum
{
    LANTERN_METHOD_GET    = 0,
    LANTERN_METHOD_HEAD   = 1,
    LANTERN_METHOD_POST   = 2,
    LANTERN_METHOD_PUT    = 3,
    LANTERN_METHOD_PATCH  = 4,
    LANTERN_METHOD_DELETE = 5
};

typedef struct lantern_header
{
    lantern_str name;
    lantern_str value;
} lantern_header;

/* One request, borrowed for the call to send(). */
typedef struct lantern_request
{
    size_t struct_size;
    lantern_method method;
    lantern_str method_name; /* "GET" */
    lantern_str url; /* absolute: scheme, host, port, path and query */
    const lantern_header* headers;
    size_t header_count;
    const uint8_t* body;
    size_t body_size;
} lantern_request;

/* Where a transport hands the answer as it comes: the status, each header
 * line, then the body (decoded from chunked) in order. Each returns false
 * when the library wants the transfer stopped: the transport then stops
 * and returns. */
/* Lifetime: valid only inside the callback that received it (see
 * lantern_credentials_sink). Do not keep it, nor use it after the callback
 * returns or from another thread. */
typedef struct lantern_response lantern_response;
LANTERN_API bool lantern_response_status(lantern_response* response, uint16_t status);
LANTERN_API bool lantern_response_header(
    lantern_response* response, const char* name, size_t name_size, const char* value, size_t value_size);
LANTERN_API bool lantern_response_body(lantern_response* response, const uint8_t* bytes, size_t size);

typedef struct lantern_transport_callbacks
{
    size_t struct_size;
    void* user;
    /* Sends the request and delivers the answer, synchronously: does TLS
     * (asking the lantern_trust, when the app has one), follows no
     * redirect, adds no header but Host and the body's framing. A
     * connection that failed or was cut: LANTERN_ERROR_TRANSPORT (what was
     * delivered stays valid: a download resumes from it); a server key
     * refused: LANTERN_ERROR_REFUSED. */
    lantern_status (*send)(
        void* user, const lantern_request* request, lantern_response* response, lantern_error* error);
    void (*release)(void* user);
} lantern_transport_callbacks;
typedef struct lantern_transport lantern_transport;
LANTERN_API lantern_status lantern_transport_create(const lantern_transport_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);
LANTERN_API void lantern_transport_free(lantern_transport* transport);

typedef int32_t lantern_transport_kind;
enum
{
    LANTERN_TRANSPORT_CURL    = 1,
    LANTERN_TRANSPORT_MBEDTLS = 2
};
/* Whether this build has the library's transport of that kind. Their
 * functions are always there; without the transport they give
 * LANTERN_ERROR_UNSUPPORTED. */
LANTERN_API bool lantern_has_transport(lantern_transport_kind kind);

/* libcurl and its TLS (desktops, phones). One transport, one connection
 * kept, one request at a time. */
typedef struct lantern_curl_options
{
    size_t struct_size;
    lantern_trust* trust; /* the server's key; NULL: the CA store alone */
    const char* ca_file; /* a PEM bundle instead of the system's; NULL: the system's */
    uint32_t connect_timeout_ms; /* 0: 10 s (Annex B.1) */
    uint32_t stall_timeout_s; /* 0: 60 s */
} lantern_curl_options;
/* curl_global_init(), once per process, before the first curl transport. */
LANTERN_API lantern_status lantern_curl_global_init(lantern_error* error);
LANTERN_API lantern_status lantern_transport_create_curl(const lantern_curl_options* options,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);

/* mbedTLS over POSIX sockets (consoles), its randomness from `random`. */
typedef struct lantern_mbedtls_options
{
    size_t struct_size;
    lantern_random* random; /* required */
    lantern_trust* trust;
    const char* ca_pem; /* the CAs trusted, PEM; NULL: pinned keys only */
    uint32_t timeout_ms; /* 0: 10 s */
} lantern_mbedtls_options;
LANTERN_API lantern_status lantern_transport_create_mbedtls(const lantern_mbedtls_options* options,
    const lantern_allocator* allocator, lantern_transport** out, lantern_error* error);

/* -------------------------------------------------------- The device's key */

/* An Ed25519 key a device makes for one server when it pairs (§ 5.4). */
typedef struct lantern_device_key lantern_device_key;
LANTERN_API lantern_status lantern_device_key_generate(lantern_random* random,
    const lantern_allocator* allocator, lantern_device_key** out, lantern_error* error);
LANTERN_API lantern_status lantern_device_key_from_seed(const uint8_t seed[32],
    const lantern_allocator* allocator, lantern_device_key** out, lantern_error* error);
/* Wipes the private key. */
LANTERN_API void lantern_device_key_free(lantern_device_key* key);
/* The 32 bytes the app keeps: the whole key derives from them. A secret. */
LANTERN_API void lantern_device_key_seed(const lantern_device_key* key, uint8_t out[32]);
LANTERN_API void lantern_device_key_public_key(const lantern_device_key* key, uint8_t out[32]);
/* keyid: base64url of the public key's SHA-256, 43 characters, and a NUL. */
LANTERN_API void lantern_device_key_keyid(const lantern_device_key* key, char out[44]);
/* The short fingerprint the server's admin compares (§ 5.7). */
LANTERN_API void lantern_device_key_fingerprint(const lantern_device_key* key, char out[20]);
LANTERN_API void lantern_device_key_sign(
    const lantern_device_key* key, const uint8_t* message, size_t size, uint8_t out[64]);
LANTERN_API bool lantern_ed25519_verify(
    const uint8_t signature[64], const uint8_t public_key[32], const uint8_t* message, size_t size);

/* ------------------------------------------ The app's request signer (§ 5.4) */

/* What a request signer sees of a request, borrowed for the call to sign():
 * the method, the whole URL, the authority and the path with its query, each
 * header set so far, and the SHA-256 of the body when there is one. */
typedef struct lantern_signing_input
{
    size_t struct_size;
    lantern_str method; /* "GET" */
    lantern_str target; /* the whole URL */
    lantern_str authority; /* host[:port], as in the URL */
    lantern_str path; /* path and query */
    const lantern_header* headers;
    size_t header_count;
    bool has_content_digest;
    uint8_t content_digest[32];
    /* A poll of a pairing made with a key (§ 5.4): signed although it
     * carries no Authorization. */
    bool keyed_poll;
} lantern_signing_input;

/* Where a signer puts the headers it adds (Signature-Input, Signature,
 * Content-Digest); copied. */
/* Lifetime: valid only inside the callback that received it (see
 * lantern_credentials_sink). */
typedef struct lantern_header_sink lantern_header_sink;
LANTERN_API lantern_status lantern_header_sink_add(
    lantern_header_sink* sink, const char* name, const char* value);

/* The hook of device-bound tokens, for an app whose key lives in a secure
 * element the library cannot read: the client calls sign() last, after every
 * other header is set, and only for a request to the server's origin. The
 * library signs by itself when the app gives its device key instead. */
typedef struct lantern_request_signer_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*sign)(
        void* user, const lantern_signing_input* request, lantern_header_sink* headers, lantern_error* error);
    void (*release)(void* user);
} lantern_request_signer_callbacks;
typedef struct lantern_request_signer lantern_request_signer;
LANTERN_API lantern_status lantern_request_signer_create(const lantern_request_signer_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_request_signer** out, lantern_error* error);
LANTERN_API void lantern_request_signer_free(lantern_request_signer* signer);

/* ------------------------------------------------ Signed requests (§ 5.4) */

/* The client signs by itself; these are the same steps one at a time, for
 * a server or a test. */
typedef struct lantern_signed_components
{
    size_t struct_size;
    const char* method; /* "GET" */
    const char* target_uri; /* as lantern_target_uri() gives it */
    const char* authorization; /* NULL or "" for a poll */
    const char* content_digest; /* NULL or "" without a body */
} lantern_signed_components;
/* "@target-uri" of an absolute URL (RFC 9421 § 2.2.2). */
LANTERN_API lantern_status lantern_target_uri(
    const char* url, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* The signature base (RFC 9421 § 2.5), "@signature-params" last. */
LANTERN_API lantern_status lantern_signature_base(const lantern_signed_components* components,
    int64_t created, const char* nonce, const char* keyid, const lantern_allocator* allocator,
    lantern_string** out, lantern_error* error);
/* Signature-Input and Signature, with `created` and a nonce of 22 to 64
 * base64url characters. */
LANTERN_API lantern_status lantern_sign_components(const lantern_device_key* key,
    const lantern_signed_components* components, int64_t created, const char* nonce,
    const lantern_allocator* allocator, lantern_string** signature_input, lantern_string** signature,
    lantern_error* error);

/* What a server checks of a signed request; absent headers are NULL. */
typedef struct lantern_signature_check
{
    size_t struct_size;
    const char* method;
    const char* target_uri;
    const char* authorization;
    const char* content_digest;
    bool has_body;
    const char* signature_input;
    const char* signature;
    uint8_t public_key[32]; /* the token's, or the pairing's */
    int64_t now; /* the server's clock */
    uint32_t skew; /* 0: 300 s */
    bool has_body_sha256;
    uint8_t body_sha256[32];
} lantern_signature_check;
typedef struct lantern_signature_verdict
{
    size_t struct_size;
    /* NONE when it holds; otherwise the code § 5.4 answers. */
    lantern_code code;
    /* For the caller's check of replays. */
    char nonce[65];
    char keyid[65];
} lantern_signature_verdict;
LANTERN_API lantern_status lantern_check_signature(
    const lantern_signature_check* check, lantern_signature_verdict* out, lantern_error* error);
/* An IMF-fixdate ("Sun, 06 Nov 1994 08:49:37 GMT") in Unix seconds. */
LANTERN_API bool lantern_parse_http_date(const char* text, int64_t* out);

/* -------------------------------------------------------------- Downloads */

/* A download in progress, kept between attempts so that the next asks for
 * the rest only (Range, If-Range), its SHA-256 state included. */
typedef struct lantern_download_state lantern_download_state;
LANTERN_API lantern_status lantern_download_state_create(
    const lantern_allocator* allocator, lantern_download_state** out, lantern_error* error);
LANTERN_API void lantern_download_state_free(lantern_download_state* state);
LANTERN_API void lantern_download_state_reset(lantern_download_state* state);
LANTERN_API uint64_t lantern_download_state_received(const lantern_download_state* state);
/* Saved next to the partial file, as a JSON document with `schema` 1.
 * load(): LANTERN_ABSENT for a newer schema (the state starts over, and
 * save() then refuses with LANTERN_ABSENT: never write over it). save()
 * keeps the members a later version added to what was loaded. */
LANTERN_API lantern_status lantern_download_state_save(
    const lantern_download_state* state, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_download_state_load(
    lantern_download_state* state, const char* json, size_t size, lantern_error* error);

/* What the app knows of the file: its entry's `file`, size and SHA-256. */
typedef struct lantern_download_target
{
    size_t struct_size;
    const char* url;
    uint64_t size;
    uint8_t sha256[32];
} lantern_download_target;

/* -------------------------------------------------------------- The client */

typedef struct lantern_client lantern_client;

typedef struct lantern_client_config
{
    size_t struct_size;
    /* "https://shelf.example.org" or "https://192.0.2.10:8443"; plain HTTP
     * on loopback only (§ 2). Required. */
    const char* origin;
    /* "Name/version" (§ 2). Required. */
    const char* user_agent;
    /* Lantern-Platform on every call (§ 4.3); NULL: none. */
    const char* platform;
    /* Accept-Language, as the app builds it; NULL: none. */
    const char* accept_language;
    /* Required; borrowed, and must outlive the client. */
    lantern_transport* transport;
    /* For a device key and a nonce per signed request; without it, the
     * client takes bearer-only tokens alone. */
    lantern_random* random;
    /* NULL: the system's clock, corrected by the server's Date. */
    lantern_clock* clock;
    /* The transport's lantern_trust, when it has one: the client pins the
     * key it pairs over and sends no token over a connection unverified. */
    lantern_trust* trust;
    lantern_deprecation_log* deprecations;
    /* NULL: the default resource. Copied. */
    const lantern_allocator* allocator;
    /* NULL: § 13's. Copied. */
    const lantern_limits* limits;
    /* The most of a problem+json read for an error; 0: 64 KiB. */
    size_t max_error_body;
    /* The app's own signer, called after the client's (rarely needed: the
     * client signs with the device key by itself); NULL: none. Borrowed, and
     * must outlive the client. */
    lantern_request_signer* signer;
} lantern_client_config;

LANTERN_API lantern_status lantern_client_create(
    const lantern_client_config* config, lantern_client** out, lantern_error* error);
LANTERN_API void lantern_client_free(lantern_client* client);

/* GET /.well-known/lantern (§ 4.2): every other call needs it first. The
 * client keeps a copy, lantern_client_server(), until the next one. */
LANTERN_API lantern_status lantern_client_handshake(
    lantern_client* client, lantern_handshake** out, lantern_error* error);
/* Borrowed; NULL before a handshake. */
LANTERN_API const lantern_handshake* lantern_client_server(const lantern_client* client);

typedef int32_t lantern_family;
enum
{
    LANTERN_FAMILY_LIBRARY    = 0,
    LANTERN_FAMILY_TITLES     = 1,
    LANTERN_FAMILY_CHANGES    = 2,
    LANTERN_FAMILY_SECTIONS   = 3,
    LANTERN_FAMILY_HOMEBREW   = 4,
    LANTERN_FAMILY_SAVES      = 5,
    LANTERN_FAMILY_CHEATS     = 6,
    LANTERN_FAMILY_REQUESTS   = 7,
    LANTERN_FAMILY_PAIRING    = 8,
    LANTERN_FAMILY_SIGNATURES = 9,
    LANTERN_FAMILY_ADMIN      = 10,
    /* Since API 2 (draft 0.5) */
    LANTERN_FAMILY_EVENTS          = 11,
    LANTERN_FAMILY_PEERS           = 12,
    LANTERN_FAMILY_SYNC            = 13,
    LANTERN_FAMILY_ENCRYPTED_SAVES = 14,
    /* Since API 6 (draft 0.7) */
    LANTERN_FAMILY_DELTAS = 15
};
/* The schema the server writes for a family, 0 when it does not offer it
 * to this caller. */
LANTERN_API uint64_t lantern_client_offers(const lantern_client* client, lantern_family family);

/* Authorization on every call to the server's origin, and to no other. */
LANTERN_API lantern_status lantern_client_set_bearer_token(
    lantern_client* client, const char* token, lantern_error* error);
/* A token bound to `key` (copied): every request carrying it is signed. */
LANTERN_API lantern_status lantern_client_set_credentials(
    lantern_client* client, const char* token, const lantern_device_key* key, lantern_error* error);
LANTERN_API void lantern_client_clear_token(lantern_client* client);
LANTERN_API bool lantern_client_has_token(const lantern_client* client);
/* Borrowed; NULL without a bound token. */
LANTERN_API const lantern_device_key* lantern_client_device_key(const lantern_client* client);
/* Seconds added to the clock for `created` (Annex B.9). */
LANTERN_API int64_t lantern_client_clock_offset(const lantern_client* client);

/* What the store kept for this server (after the handshake): *signed_in
 * false when nothing: the device pairs. */
LANTERN_API lantern_status lantern_client_sign_in(
    lantern_client* client, lantern_credential_store* store, bool* signed_in, lantern_error* error);
LANTERN_API lantern_status lantern_client_forget(
    lantern_client* client, lantern_credential_store* store, lantern_error* error);

/* ---------------------------------------------------------- Pairing (§ 5.2) */

typedef struct lantern_pairing_options
{
    size_t struct_size;
    const char* device; /* the name the user sees ("Lea's Switch") */
    const char* const* scopes; /* "library", "saves", … */
    size_t scope_count;
    const char* invitation; /* an invitation's code (§ 5.5): approved at once */
    /* A token without a device key, for a server that still takes them;
     * false (the default): a key is made and the token bound to it. */
    bool bearer_only;
} lantern_pairing_options;

typedef struct lantern_pairing lantern_pairing;
LANTERN_API lantern_status lantern_client_start_pairing(lantern_client* client,
    const lantern_pairing_options* options, lantern_pairing** out, lantern_error* error);
LANTERN_API void lantern_pairing_free(lantern_pairing* pairing);
/* code, verify, verify_complete (a QR code), interval, expires. */
LANTERN_API const lantern_pairing_code* lantern_pairing_get_code(const lantern_pairing* pairing);
/* Seconds to wait before the next poll. */
LANTERN_API uint32_t lantern_pairing_get_wait(const lantern_pairing* pairing);
/* The server key's short fingerprint, to show next to the code; empty when
 * the client had no lantern_trust. */
LANTERN_API lantern_str lantern_pairing_get_fingerprint(const lantern_pairing* pairing);
LANTERN_API bool lantern_pairing_get_spki(const lantern_pairing* pairing, uint8_t out[32]);
/* Borrowed; NULL for a bearer-only pairing. */
LANTERN_API const lantern_device_key* lantern_pairing_get_key(const lantern_pairing* pairing);

typedef int32_t lantern_poll_state;
enum
{
    LANTERN_POLL_WAITING = 0, /* poll again after lantern_pairing_get_wait() seconds */
    LANTERN_POLL_PAIRED  = 1 /* the client holds its token, kept in `store` when given */
};
/* GET poll, signed by the pairing's key. 410 (gone): refused, expired or
 * collected. `store` may be NULL. */
LANTERN_API lantern_status lantern_client_poll_pairing(lantern_client* client, lantern_pairing* pairing,
    lantern_credential_store* store, lantern_poll_state* state, lantern_error* error);

/* ------------------------------------------------------------- The library */

typedef struct lantern_apps_query
{
    size_t struct_size;
    const char* platform; /* overrides Lantern-Platform */
    const char* type;
    const char* title_id;
    const char* q;
    const char* sort; /* "name", "added" or "release" */
    uint32_t page_size; /* 0: the server's */
    const char* cursor; /* a page's `next` */
    const char* format; /* since version 7: keeps the apps of one format (§ 6.2); an unknown one gives an
                           empty list */
} lantern_apps_query;
/* § 6.2: a page; pass its `next` as the next query's cursor. A 410
 * (LANTERN_CODE_GONE): the cursor expired, read from the start. */
LANTERN_API lantern_status lantern_client_apps(
    lantern_client* client, const lantern_apps_query* query, lantern_apps_page** out, lantern_error* error);

typedef struct lantern_installed_app
{
    const char* app_id;
    uint64_t version_code;
} lantern_installed_app;
typedef struct lantern_missing_request
{
    size_t struct_size;
    const lantern_installed_app* installed;
    size_t installed_count;
    const char* const* want; /* "update", "dlc" */
    size_t want_count;
    /* Since version 7 (§ 6.3): what the device can install. NULL: not sent,
     * the filter is not applied. Not NULL with a count of 0: an empty array,
     * which leaves out every app. */
    const char* const* formats; /* the package formats it reads */
    size_t formats_count;
    const char* const* satisfies; /* the `requires` tokens it provides */
    size_t satisfies_count;
} lantern_missing_request;
/* § 6.3: needs a platform (the configuration's, or `platform`). */
LANTERN_API lantern_status lantern_client_missing(lantern_client* client,
    const lantern_missing_request* request, const char* cursor, const char* platform, lantern_apps_page** out,
    lantern_error* error);
/* § 6.4: without `since`, no apps and the current token. */
LANTERN_API lantern_status lantern_client_changes(
    lantern_client* client, const char* since, lantern_changes** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_sections(
    lantern_client* client, lantern_sections** out, lantern_error* error);
/* § 7.1, § 7.2 (100 ids at most), § 7.3. */
LANTERN_API lantern_status lantern_client_title(
    lantern_client* client, const char* title_id, lantern_title** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_titles(
    lantern_client* client, const char* const* ids, size_t count, lantern_titles** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_title_changes(
    lantern_client* client, const char* since, lantern_title_changes** out, lantern_error* error);

/* § 6.6: downloads `target` into `sink` from what `state` received (a
 * Range request), hashing as it goes: LANTERN_OK only when the whole file
 * is there and its SHA-256 is the target's. A transport error leaves
 * `state` where it was cut: call again to resume. A digest or size that
 * does not match is LANTERN_ERROR_INTEGRITY, and `state` starts over. */
LANTERN_API lantern_status lantern_client_download(lantern_client* client,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);

/* ---------------------------------------------------------- Homebrew (§ 8) */

typedef struct lantern_homebrew_query
{
    size_t struct_size;
    const char* platform;
    const char* q;
    const char* kind;
    const char* genre;
    uint32_t page_size;
    const char* cursor;
} lantern_homebrew_query;
LANTERN_API lantern_status lantern_client_homebrew(lantern_client* client,
    const lantern_homebrew_query* query, lantern_homebrew_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_homebrew_entry(
    lantern_client* client, const char* id, lantern_homebrew** out, lantern_error* error);
typedef struct lantern_installed_homebrew
{
    const char* id;
    uint64_t build;
} lantern_installed_homebrew;
typedef struct lantern_homebrew_updates_request
{
    size_t struct_size;
    const lantern_installed_homebrew* installed;
    size_t installed_count;
} lantern_homebrew_updates_request;
LANTERN_API lantern_status lantern_client_homebrew_updates(lantern_client* client,
    const lantern_homebrew_updates_request* request, const char* cursor, const char* platform,
    lantern_homebrew_page** out, lantern_error* error);

/* § 8.2: the package for a device of architecture `device_arch` (NULL for
 * a platform of one architecture); borrowed from `entry`. */
LANTERN_API lantern_status lantern_pick_package(const lantern_homebrew* entry, const char* device_arch,
    const lantern_package** out, lantern_error* error);

typedef int32_t lantern_placement;
enum
{
    LANTERN_PLACEMENT_SINGLE_FILE      = 0,
    LANTERN_PLACEMENT_ARCHIVE          = 1,
    LANTERN_PLACEMENT_SYSTEM_INSTALLER = 2
};
/* What installing a package writes (§ 8.3), checked before anything is
 * downloaded: formats, paths in the profile's roots, the manifest's digest.
 * Anything else is LANTERN_ERROR_REFUSED: install nothing. */
typedef struct lantern_install_plan lantern_install_plan;
LANTERN_API lantern_status lantern_plan_install(const lantern_homebrew* entry, const lantern_package* package,
    const lantern_allocator* allocator, lantern_install_plan** out, lantern_error* error);
LANTERN_API void lantern_install_plan_free(lantern_install_plan* plan);
LANTERN_API lantern_placement lantern_install_plan_get_placement(const lantern_install_plan* plan);
/* A system installer: ask the user before handing the package over. */
LANTERN_API bool lantern_install_plan_get_ask_before_installer(const lantern_install_plan* plan);
/* How many files need the user's consent: show each, install only on yes. */
LANTERN_API size_t lantern_install_plan_get_consent_count(const lantern_install_plan* plan);
LANTERN_API size_t lantern_install_plan_get_file_count(const lantern_install_plan* plan);
typedef struct lantern_planned_file
{
    size_t struct_size;
    lantern_str path;
    uint64_t size;
    uint8_t sha256[32];
    bool needs_consent;
} lantern_planned_file;
/* False past the end. */
LANTERN_API bool lantern_install_plan_get_file(
    const lantern_install_plan* plan, size_t index, lantern_planned_file* out);

/* § 8.3: the files of the old package's manifest the new one has not,
 * which an update removes. */
LANTERN_API lantern_status lantern_files_to_remove(const lantern_package* old_package,
    const lantern_package* new_package, const lantern_allocator* allocator, lantern_strings** out,
    lantern_error* error);
typedef struct lantern_installed_system_id
{
    const char* id;
    const char* system_id;
} lantern_installed_system_id;
/* § 8.3: refused when the entry's system_id is another id's on the device. */
LANTERN_API lantern_status lantern_check_system_id(const lantern_homebrew* entry,
    const lantern_installed_system_id* installed, size_t count, lantern_error* error);
/* § 8.6: a port's data_root and data paths. */
LANTERN_API lantern_status lantern_check_port(const lantern_homebrew* entry, lantern_error* error);
/* § 8.2's canonical manifest's SHA-256. */
LANTERN_API void lantern_manifest_digest(const lantern_package* package, uint8_t out[32]);

/* § 8.4: the signature covering `package`. */
typedef struct lantern_package_signature
{
    size_t struct_size;
    bool is_signed;
    uint8_t public_key[32];
} lantern_package_signature;
/* An unsigned package is not an error; one that does not verify is
 * LANTERN_ERROR_SIGNATURE: install nothing. */
LANTERN_API lantern_status lantern_verify_package_signature(const lantern_homebrew* entry,
    const lantern_package* package, lantern_package_signature* out, lantern_error* error);

typedef int32_t lantern_pin_verdict;
enum
{
    LANTERN_PIN_FIRST_INSTALL     = 0,
    LANTERN_PIN_SAME              = 1,
    LANTERN_PIN_NEWLY_SIGNED      = 2,
    LANTERN_PIN_KEY_CHANGED       = 3, /* refused unless the user accepts */
    LANTERN_PIN_SIGNATURE_REMOVED = 4 /* refused unless the user accepts */
};
typedef struct lantern_pin_check
{
    size_t struct_size;
    lantern_pin_verdict verdict;
    bool has_pinned;
    lantern_pin pinned;
    lantern_pin offered;
    /* Show both short fingerprints; install only when the user accepts. */
    bool needs_consent;
} lantern_pin_check;
LANTERN_API lantern_status lantern_check_pin(lantern_pin_store* store, const char* platform, const char* id,
    const lantern_package_signature* signature, lantern_pin_check* out, lantern_error* error);
/* After the install: pins what the package carried. */
LANTERN_API lantern_status lantern_commit_pin(lantern_pin_store* store, const char* platform, const char* id,
    const lantern_pin_check* check, bool user_accepted_change, lantern_error* error);

/* § 8.6: whether a port has its data before it launches. */
typedef struct lantern_data_probe_callbacks
{
    size_t struct_size;
    void* user;
    /* The size of the file at `path`, *present false when it is not there. */
    lantern_status (*size)(void* user, lantern_str path, uint64_t* size, bool* present);
    lantern_status (*sha256)(void* user, lantern_str path, uint8_t out[32]);
    void (*release)(void* user);
} lantern_data_probe_callbacks;
typedef struct lantern_data_probe lantern_data_probe;
LANTERN_API lantern_status lantern_data_probe_create(const lantern_data_probe_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_data_probe** out, lantern_error* error);
LANTERN_API void lantern_data_probe_free(lantern_data_probe* probe);

typedef struct lantern_launch_check lantern_launch_check;
typedef int32_t lantern_data_issue;
enum
{
    LANTERN_DATA_MISSING         = 0,
    LANTERN_DATA_UNKNOWN_VERSION = 1,
    LANTERN_DATA_WRONG_SIZE      = 2
};
typedef struct lantern_launch_issue
{
    size_t struct_size;
    lantern_str path; /* relative to data_root */
    lantern_str hint;
    lantern_data_issue issue;
    bool in_group;
} lantern_launch_issue;
/* The port must have passed lantern_check_port(). */
LANTERN_API lantern_status lantern_launch_check_run(const lantern_port* port, lantern_data_probe* probe,
    const lantern_allocator* allocator, lantern_launch_check** out, lantern_error* error);
LANTERN_API void lantern_launch_check_free(lantern_launch_check* check);
LANTERN_API bool lantern_launch_check_get_ready(const lantern_launch_check* check);
/* A file taken on its presence alone (SHA-1 or MD5 only). */
LANTERN_API bool lantern_launch_check_get_unverified(const lantern_launch_check* check);
LANTERN_API size_t lantern_launch_check_get_issue_count(const lantern_launch_check* check);
LANTERN_API bool lantern_launch_check_get_issue(
    const lantern_launch_check* check, size_t index, lantern_launch_issue* out);

/* § 8.7: offer, warn or refuse, from `requires` and what the app knows. */
typedef struct lantern_version_fact
{
    const char* key; /* "firmware", "atmosphere", "glibc"… */
    const char* value; /* dotted, "18.0.0" */
} lantern_version_fact;
typedef struct lantern_device_facts
{
    size_t struct_size;
    const lantern_version_fact* versions;
    size_t version_count;
    bool has_ram_mb;
    uint64_t ram_mb;
    bool has_screen;
    uint32_t screen_width;
    uint32_t screen_height;
    bool has_gpus;
    const char* const* gpus; /* "gles2", "vulkan"… */
    size_t gpu_count;
} lantern_device_facts;
typedef int32_t lantern_offer;
enum
{
    LANTERN_OFFER  = 0,
    LANTERN_WARN   = 1,
    LANTERN_REFUSE = 2
};
typedef int32_t lantern_condition_state;
enum
{
    LANTERN_CONDITION_MET        = 0,
    LANTERN_CONDITION_FAILED     = 1,
    LANTERN_CONDITION_UNREADABLE = 2
};
typedef struct lantern_condition
{
    size_t struct_size;
    lantern_str key; /* "min.glibc", "gpu", or an unknown member's key */
    lantern_str detail; /* for people */
    lantern_condition_state state;
} lantern_condition;
typedef struct lantern_requires_check lantern_requires_check;
/* `platform` names the profile (Annex A); UNSUPPORTED without one. */
LANTERN_API lantern_status lantern_check_requires(const lantern_requires* requires_, const char* platform,
    const lantern_device_facts* device, const lantern_allocator* allocator, lantern_requires_check** out,
    lantern_error* error);
LANTERN_API void lantern_requires_check_free(lantern_requires_check* check);
LANTERN_API lantern_offer lantern_requires_check_get_offer(const lantern_requires_check* check);
LANTERN_API size_t lantern_requires_check_get_condition_count(const lantern_requires_check* check);
LANTERN_API bool lantern_requires_check_get_condition(
    const lantern_requires_check* check, size_t index, lantern_condition* out);

/* § 6.1, Annex B.15 (since version 7): packages a device cannot use, and
 * variants of one game. The apps are those of a page or a list; an
 * `installed` array holds the apps the device has installed. */
typedef int32_t lantern_install;
enum
{
    LANTERN_INSTALL     = 0, /* the client knows the format and every token, and no update is inside */
    LANTERN_UNAVAILABLE = 1 /* listed, not installed, with reasons */
};
typedef struct lantern_install_decision lantern_install_decision;
/* Whether a client installs `app`. `formats`: the package formats it knows;
 * `satisfies`: the `requires` tokens it knows and the device provides;
 * `installed` (may be NULL with a count of 0): the apps the device has
 * installed. A format or a token it does not know is refused (L-6.1-3,
 * L-6.1-4), and so is an update that an installed app includes (L-6.1-5). */
LANTERN_API lantern_status lantern_app_install_decision(const lantern_app* app, const char* const* formats,
    size_t formats_count, const char* const* satisfies, size_t satisfies_count,
    const lantern_app* const* installed, size_t installed_count, const lantern_allocator* allocator,
    lantern_install_decision** out, lantern_error* error);
LANTERN_API void lantern_install_decision_free(lantern_install_decision* decision);
LANTERN_API lantern_install lantern_install_decision_get_verdict(const lantern_install_decision* decision);
/* "format 'xcz'", "requires 'sigpatch'", "already included by an installed app". */
LANTERN_API size_t lantern_install_decision_get_reason_count(const lantern_install_decision* decision);
LANTERN_API lantern_str lantern_install_decision_get_reason_at(
    const lantern_install_decision* decision, size_t index);
/* L-6.1-5: whether `app` is an update that an installed app includes at its
 * `version_code` or above. */
LANTERN_API bool lantern_app_included(
    const lantern_app* app, const lantern_app* const* installed, size_t installed_count);
/* Annex B.15: the variant to install by default among apps that share an
 * `app_id` and a `version_code`: the fewest `requires`, then the smallest
 * `size`, then the smaller `id`. One of `variants`, NULL for none. */
LANTERN_API const lantern_app* lantern_prefer_variant(const lantern_app* const* variants, size_t count);

/* Annex A.1 (since version 21): where a client writes a `nup`, a package a
 * launcher runs from the SD card (L-A.1-2, L-A.1-4). One file
 * `/Games/<name> [<app_id>][v<version_code>].nup`, or on FAT32 (`fat32`) a
 * file over LANTERN_NUP_PART bytes in parts of at most that many bytes,
 * `....nup.001`, `....nup.002` and so on, in order. `<name>` is `title`
 * without the characters the file systems forbid, the spaces and dots at its
 * ends trimmed, and cut at a character so that every name stays under 255
 * bytes (`game` when nothing is left). The file is written as `<path>.part`
 * first and renamed once its SHA-256 is checked (L-A.1-3, not in this list). */
#define LANTERN_NUP_PART 4294967295ULL
typedef struct lantern_nup_files lantern_nup_files;
LANTERN_API lantern_status lantern_nup_files_create(const char* title, const char* app_id,
    int64_t version_code, uint64_t size, bool fat32, const lantern_allocator* allocator,
    lantern_nup_files** out, lantern_error* error);
LANTERN_API void lantern_nup_files_free(lantern_nup_files* files);
LANTERN_API size_t lantern_nup_files_get_count(const lantern_nup_files* files);
LANTERN_API lantern_str lantern_nup_files_get_path_at(const lantern_nup_files* files, size_t index);
LANTERN_API uint64_t lantern_nup_files_get_size_at(const lantern_nup_files* files, size_t index);

/* Paths on the device (§ 8.2, § 8.6). */
typedef int32_t lantern_path_problem;
enum
{
    LANTERN_PATH_OK            = 0,
    LANTERN_PATH_EMPTY         = 1,
    LANTERN_PATH_NOT_ABSOLUTE  = 2,
    LANTERN_PATH_ABSOLUTE      = 3,
    LANTERN_PATH_DRIVE_LETTER  = 4,
    LANTERN_PATH_EMPTY_PART    = 5,
    LANTERN_PATH_DOT_PART      = 6,
    LANTERN_PATH_BACKSLASH     = 7,
    LANTERN_PATH_COLON         = 8,
    LANTERN_PATH_QUOTE         = 9,
    LANTERN_PATH_CONTROL       = 10,
    LANTERN_PATH_PART_TOO_LONG = 11,
    LANTERN_PATH_TOO_LONG      = 12,
    LANTERN_PATH_NOT_A_FOLDER  = 13
};
LANTERN_API lantern_path_problem lantern_check_device_path(const char* path, size_t size);
LANTERN_API lantern_path_problem lantern_check_data_path(const char* path, size_t size);
LANTERN_API lantern_path_problem lantern_check_data_root(const char* path, size_t size);
/* For people ("a part is . or .."). */
LANTERN_API const char* lantern_path_problem_text(lantern_path_problem problem);
typedef int32_t lantern_root_match;
enum
{
    LANTERN_ROOT_OUTSIDE    = 0,
    LANTERN_ROOT_FREE       = 1,
    LANTERN_ROOT_CONSENT    = 2,
    LANTERN_ROOT_NO_PROFILE = 3
};
LANTERN_API lantern_root_match lantern_match_roots(
    const char* platform, const char* homebrew_id, const char* path);
/* The core's forms (§ 4.3, § 8.1). */
LANTERN_API bool lantern_is_platform_name(const char* name);
LANTERN_API bool lantern_is_homebrew_id(const char* id);
/* Whether Annex A has a profile for the platform. */
LANTERN_API bool lantern_has_profile(const char* platform);

/* ------------------------------------------------------------ Cheats (§ 10) */

typedef struct lantern_cheats_query
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* build_id;
} lantern_cheats_query;
LANTERN_API lantern_status lantern_client_cheats(lantern_client* client, const lantern_cheats_query* query,
    lantern_cheat_sets** out, lantern_error* error);
/* A set's text (1 MiB at most), checked against its size and SHA-256. */
LANTERN_API lantern_status lantern_client_cheat_text(
    lantern_client* client, const lantern_cheat_set* set, lantern_string** out, lantern_error* error);
typedef struct lantern_cheat_write
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* build_id;
    const char* source;
    const char* note;
    const char* text;
} lantern_cheat_write;
/* Scope cheats.write: POST (409 conflict when it exists), PUT, DELETE. */
LANTERN_API lantern_status lantern_client_create_cheat_set(
    lantern_client* client, const lantern_cheat_write* set, lantern_cheat_set** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_replace_cheat_set(
    lantern_client* client, const char* id, const lantern_cheat_write* set, lantern_error* error);
LANTERN_API lantern_status lantern_client_delete_cheat_set(
    lantern_client* client, const char* id, lantern_error* error);

/* ------------------------------------------------------------- Saves (§ 9) */

/* The account's backups, newest first per title. */
LANTERN_API lantern_status lantern_client_saves(lantern_client* client, const char* title_id,
    const char* platform, lantern_saves** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_download_save(lantern_client* client, const lantern_save* save,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);
LANTERN_API lantern_status lantern_client_delete_save(
    lantern_client* client, const lantern_save* save, lantern_error* error);

typedef struct lantern_save_info
{
    size_t struct_size;
    const char* platform; /* overrides the configuration's */
    const char* kind; /* account, device, bcat, cache, other */
    const char* slot;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile; /* 64 bytes at most */
    const char* note; /* 120 bytes at most */
    /* Since API 2: an archive encrypted on the device (§ 9.4), its save key's
     * id (lantern_save_key_id_text()), sent as Lantern-Save-Encryption.
     * Leave profile and note out unless the user wants them shown. */
    const char* encryption_key_id;
} lantern_save_info;
/* § 9.2: at most limits.save_body bytes, in one request. */
LANTERN_API lantern_status lantern_client_upload_save(lantern_client* client, const char* title_id,
    const uint8_t* archive, size_t size, const lantern_save_info* info, lantern_save** out,
    lantern_error* error);

typedef struct lantern_upload_request
{
    size_t struct_size;
    uint64_t size;
    uint8_t sha256[32];
    const char* kind;
    const char* slot;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile;
    const char* note;
    /* Since API 2: an encrypted backup's `encryption` (§ 9.4), both or
     * neither; lantern_encrypting_source_describe() sets them */
    const char* encryption_scheme;
    const char* encryption_key_id;
} lantern_upload_request;
/* § 9.3, a step at a time: open, HEAD, PATCH a chunk, DELETE. */
LANTERN_API lantern_status lantern_client_open_upload(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, const char* platform, lantern_upload_session** out,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_upload_offset(
    lantern_client* client, const char* upload, uint64_t* offset, lantern_error* error);
/* § 9.3, L-9.3-3: HEAD, with Upload-Length and Lantern-Chunk-Size when the
 * server sends them, for an app that kept only the upload's address (the
 * resumable call below reads the chunk size from it). Since API 6. */
typedef struct lantern_upload_head
{
    size_t struct_size;
    uint64_t offset;
    bool has_length;
    uint64_t length;
    bool has_chunk_size;
    uint64_t chunk_size;
} lantern_upload_head;
LANTERN_API lantern_status lantern_client_upload_head(
    lantern_client* client, const char* upload, lantern_upload_head* out, lantern_error* error);
/* *save is set (owned) once the last chunk is in, NULL before; a 409
 * (conflict) says the offset is not the server's: ask upload_offset(). */
LANTERN_API lantern_status lantern_client_upload_chunk(lantern_client* client, const char* upload,
    uint64_t offset, const uint8_t* chunk, size_t size, uint64_t* new_offset, lantern_save** save,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_abandon_upload(
    lantern_client* client, const char* upload, lantern_error* error);

/* An upload in progress, kept to resume after a cut or a restart. */
typedef struct lantern_upload_progress lantern_upload_progress;
LANTERN_API lantern_status lantern_upload_progress_create(
    const lantern_allocator* allocator, lantern_upload_progress** out, lantern_error* error);
LANTERN_API void lantern_upload_progress_free(lantern_upload_progress* progress);
LANTERN_API void lantern_upload_progress_reset(lantern_upload_progress* progress);
/* The upload's address (empty before it is opened), and what the server has. */
LANTERN_API lantern_str lantern_upload_progress_url(const lantern_upload_progress* progress);
LANTERN_API uint64_t lantern_upload_progress_offset(const lantern_upload_progress* progress);
/* As lantern_download_state_save() and _load(): JSON with `schema` 1. */
LANTERN_API lantern_status lantern_upload_progress_save(
    const lantern_upload_progress* progress, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_upload_progress_load(
    lantern_upload_progress* progress, const char* json, size_t size, lantern_error* error);
/* § 9.3 whole: opens the upload, or asks where it is, then sends the rest
 * in chunks of at most `max_chunk` bytes (0: 1 MiB). A lost connection
 * leaves `progress` where the server is: call again to resume. */
LANTERN_API lantern_status lantern_client_upload_resumable(lantern_client* client, const char* title_id,
    const lantern_upload_request* request, lantern_upload_source* source, lantern_upload_progress* progress,
    size_t max_chunk, const char* platform, lantern_save** out, lantern_error* error);

/* ---------------------------------------------------------- Requests (§ 11) */

LANTERN_API lantern_status lantern_client_requests(
    lantern_client* client, const char* platform, lantern_title_requests** out, lantern_error* error);
typedef struct lantern_request_create
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
} lantern_request_create;
/* 201 for a new request, 200 for the open one of the same title. */
LANTERN_API lantern_status lantern_client_request_title(lantern_client* client,
    const lantern_request_create* request, lantern_title_request** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_withdraw_request(
    lantern_client* client, const char* id, lantern_error* error);

/* ---------------------------------------------------- Administration (§ 5.7) */

typedef struct lantern_page_query
{
    size_t struct_size;
    uint32_t page_size; /* 0: the server's */
    const char* cursor;
} lantern_page_query;
typedef struct lantern_admin_user_create
{
    size_t struct_size;
    const char* name;
    const char* const* scopes;
    size_t scope_count;
    const char* state;
} lantern_admin_user_create;
typedef struct lantern_admin_user_update
{
    size_t struct_size;
    const char* state; /* NULL: unchanged */
    const char* const* scopes; /* NULL: unchanged; not NULL with a zero count: no scope at all */
    size_t scope_count;
} lantern_admin_user_update;
typedef struct lantern_rating_cap_input
{
    size_t struct_size;
    bool has_age;
    uint64_t age;
    const char* system;
    const char* rating;
    const char* unrated;
} lantern_rating_cap_input;
typedef struct lantern_admin_pairing_decision
{
    size_t struct_size;
    const char* decision; /* "approve" or "refuse" */
    const char* user;
    const char* const* scopes;
    size_t scope_count;
    const lantern_rating_cap_input* rating_cap; /* NULL: none */
} lantern_admin_pairing_decision;
typedef struct lantern_admin_request_decision
{
    size_t struct_size;
    const char* decision; /* "decline" or "done" */
    const char* reason; /* with "decline" only: 1 to 512 bytes the requester reads; NULL: none */
} lantern_admin_request_decision;
typedef struct lantern_invitation_create
{
    size_t struct_size;
    const char* user;
    const char* const* scopes;
    size_t scope_count;
    const char* expires; /* RFC 3339 */
    uint64_t devices;
    const lantern_rating_cap_input* rating_cap;
    const char* note;
} lantern_invitation_create;

LANTERN_API lantern_status lantern_client_admin_users(
    lantern_client* client, const lantern_page_query* page, lantern_admin_users** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_create_user(lantern_client* client,
    const lantern_admin_user_create* user, lantern_admin_user** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_update_user(lantern_client* client, const char* name,
    const lantern_admin_user_update* change, lantern_admin_user** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_devices(lantern_client* client, const char* user,
    const lantern_page_query* page, lantern_admin_devices** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_revoke_device(
    lantern_client* client, const char* id, lantern_error* error);
/* Each waiting pairing's code and key, to compare with the console's screen. */
LANTERN_API lantern_status lantern_client_admin_pairings(lantern_client* client,
    const lantern_page_query* page, lantern_admin_pairings** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_decide_pairing(lantern_client* client, const char* id,
    const lantern_admin_pairing_decision* decision, lantern_error* error);
/* Every account's requests, newest first (§ 11), filtered by status (open,
 * done, declined), user and platform when given (NULL: any). */
LANTERN_API lantern_status lantern_client_admin_requests(lantern_client* client, const char* status,
    const char* user, const char* platform, const lantern_page_query* page, lantern_admin_requests** out,
    lantern_error* error);
/* An admin's decision on an open request; one no longer open is a 409. */
LANTERN_API lantern_status lantern_client_admin_decide_request(lantern_client* client, const char* id,
    const lantern_admin_request_decision* decision, lantern_title_request** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_invitations(
    lantern_client* client, const lantern_page_query* page, lantern_invitations** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_create_invitation(lantern_client* client,
    const lantern_invitation_create* invitation, lantern_invitation** out, lantern_error* error);
LANTERN_API lantern_status lantern_client_admin_revoke_invitation(
    lantern_client* client, const char* id, lantern_error* error);

/* ----------------------------------------------------- Discovery (§ 4.1) */

/* {"schema":1,"lantern":"discover"}, to send to UDP 47115. */
LANTERN_API lantern_str lantern_discovery_request(void);
/* A datagram read as a reply: LANTERN_ABSENT for a newer schema; an error
 * for one that is not a reply (drop it). */
LANTERN_API lantern_status lantern_read_discovery_datagram(const uint8_t* bytes, size_t size,
    const lantern_allocator* allocator, lantern_discovery_reply** out, lantern_error* error);
/* "https://<address>:<port>" (IPv6 in brackets, its zone, `fe80::1%eth0`, as
 * `%25eth0`): the origin a client takes. */
LANTERN_API lantern_status lantern_discovered_origin(const char* address, uint16_t port,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

typedef struct lantern_datagram
{
    size_t size; /* bytes received into the buffer */
    char address[64]; /* the source, as text, NUL-terminated */
    uint16_t port;
} lantern_datagram;
typedef struct lantern_udp_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*send_to)(
        void* user, const char* address, uint16_t port, const uint8_t* bytes, size_t size);
    /* The next datagram into buffer[0..capacity), *received false when none
     * came within `timeout_ms`. */
    lantern_status (*receive)(void* user, uint8_t* buffer, size_t capacity, uint32_t timeout_ms,
        lantern_datagram* out, bool* received);
    void (*release)(void* user);
    /* Since API 20. Whether this is an IPv6 socket (NULL: IPv4): DNS-SD
     * writes to the group of its family, ff02::fb or 224.0.0.251. */
    bool (*is_ipv6)(void* user);
} lantern_udp_callbacks;
typedef struct lantern_udp_socket lantern_udp_socket;
LANTERN_API lantern_status lantern_udp_socket_create(const lantern_udp_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_udp_socket** out, lantern_error* error);
LANTERN_API void lantern_udp_socket_free(lantern_udp_socket* socket);

/* A peer (§ 19.4), where its discovery reply says it serves. */
typedef struct lantern_peer_endpoint
{
    size_t struct_size;
    const char* host; /* the reply's source address */
    uint16_t port;
    const char* base; /* "/lantern" */
    bool tls;
} lantern_peer_endpoint;

/* A peer found (§ 19.5): a hint, as a server's reply is; borrowed for the call. */
typedef struct lantern_discovered_peer
{
    size_t struct_size;
    lantern_str address; /* the reply's source */
    const lantern_peer_reply* reply;
    lantern_peer_endpoint endpoint; /* its texts NUL-terminated, borrowed */
} lantern_discovered_peer;
/* Once per peer (by uid); false to stop. Since API 2. */
typedef bool (*lantern_discovery_peer_handler)(void* user, const lantern_discovered_peer* peer);

typedef struct lantern_discovered_server
{
    size_t struct_size;
    lantern_str address; /* the reply's source */
    lantern_str origin; /* "https://<address>:<port>" */
    const lantern_discovery_reply* reply;
} lantern_discovered_server;
/* Once per server (by uid); false to stop. Everything is borrowed for the call. */
typedef bool (*lantern_discovery_handler)(void* user, const lantern_discovered_server* server);
typedef struct lantern_discovery_options
{
    size_t struct_size;
    const char* address; /* the subnet's broadcast ("192.168.1.255"), or one server's */
    uint16_t port; /* 0: 47115 */
    uint32_t wait_ms; /* how long to listen; 0: 1500 */
    uint32_t attempts; /* requests sent over the wait; 0: 2 */
    const lantern_limits* limits;
    /* Since API 2: ask the peers too (§ 19.5), at most once a minute, each
     * one found given to `on_peer` (with the same `user`) */
    bool peers;
    lantern_discovery_peer_handler on_peer;
} lantern_discovery_options;
LANTERN_API lantern_status lantern_discover(lantern_udp_socket* socket,
    const lantern_discovery_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);

/* DNS-SD (§ 4.1, § 19.5): the servers (or the peers) advertised with multicast
 * DNS, found by a single question sent from a port of the client's own, which
 * responders answer straight back (RFC 6762 § 6.7): no group is joined. The
 * servers come to `handler` as discover()'s do, once each by uid; a peer to
 * `on_peer`, once each by name and address, with an empty `uid` (an
 * advertisement has none) and one slot. The question goes to 224.0.0.251 on an
 * IPv4 socket and to ff02::fb on an IPv6 one (`is_ipv6` of its callbacks).
 * Since API 5; IPv6 since API 20. */
typedef int32_t lantern_dnssd_ip_version;
enum
{
    LANTERN_DNSSD_IP_ALL = 0, /* a host's IPv4 address when it has one, its IPv6 one otherwise */
    LANTERN_DNSSD_IP_V4  = 1,
    LANTERN_DNSSD_IP_V6  = 2,
};
typedef struct lantern_dnssd_options
{
    size_t struct_size;
    const char* address; /* NULL: the group, 224.0.0.251; or one responder's address */
    uint16_t port; /* 0: 5353 */
    uint32_t wait_ms; /* how long to listen; 0: 2000 */
    const lantern_limits* limits;
    /* Browse `_lantern-peer._tcp` instead of `_lantern._tcp`: the peers come to `on_peer` */
    bool peers;
    lantern_discovery_peer_handler on_peer;
    /* Since API 20. NULL: ff02::fb, or one responder's IPv6 address; for an
     * IPv6 socket, `address` NULL stands for it too */
    const char* address6;
    lantern_dnssd_ip_version ip_version; /* which address of a host is offered */
} lantern_dnssd_options;
LANTERN_API lantern_status lantern_browse_dnssd(lantern_udp_socket* socket,
    const lantern_dnssd_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);
/* Since API 20. The same on two sockets, one for each family: `address` and
 * `address6` are asked on the IPv4 and the IPv6 one, and both are read. With
 * `LANTERN_DNSSD_IP_ALL`, an IPv6 socket that cannot send leaves the browse to
 * IPv4; with `LANTERN_DNSSD_IP_V6` it is an error. A link-local IPv6 address
 * (fe80::/10) comes with the zone its answer came by (`fe80::1%eth0`, and
 * `%25eth0` in the origin, RFC 6874); one that came with none is not offered. */
LANTERN_API lantern_status lantern_browse_dnssd_dual(lantern_udp_socket* socket4, lantern_udp_socket* socket6,
    const lantern_dnssd_options* options, lantern_discovery_handler handler, void* user,
    lantern_error* error);

/* ===================================================== Draft 0.5 (API 2) */

/* ------------------------------------------------------- Events (§ 18) */

typedef int32_t lantern_event_kind;
enum
{
    LANTERN_EVENT_READY    = 0,
    LANTERN_EVENT_LIBRARY  = 1,
    LANTERN_EVENT_REQUEST  = 2,
    LANTERN_EVENT_PAIRING  = 3,
    LANTERN_EVENT_SAVE     = 4,
    LANTERN_EVENT_SYNC     = 5,
    LANTERN_EVENT_SHUTDOWN = 6
};
/* "ready", "library"…; "" for another value. */
LANTERN_API const char* lantern_event_kind_name(lantern_event_kind kind);

/* What the app keeps between streams: the last event's id (Last-Event-ID),
 * the server's `retry`, the connections that failed in a row. */
typedef struct lantern_event_stream_state lantern_event_stream_state;
LANTERN_API lantern_status lantern_event_stream_state_create(
    const lantern_allocator* allocator, lantern_event_stream_state** out, lantern_error* error);
LANTERN_API void lantern_event_stream_state_free(lantern_event_stream_state* state);
/* Empty: the stream starts from now (its `ready` gives where). */
LANTERN_API lantern_str lantern_event_stream_state_last_id(const lantern_event_stream_state* state);
/* An id the app kept (512 bytes at most): false, and nothing set, otherwise. */
LANTERN_API bool lantern_event_stream_state_set_last_id(lantern_event_stream_state* state, const char* id);
/* § 18.1's 410: read again what is shown, and connect without an id. */
LANTERN_API void lantern_event_stream_state_forget_position(lantern_event_stream_state* state);
LANTERN_API uint32_t lantern_event_stream_state_retry_ms(const lantern_event_stream_state* state);
LANTERN_API uint32_t lantern_event_stream_state_failures(const lantern_event_stream_state* state);
/* How long to wait before connecting again (L-18.1-9): `retry` at least,
 * doubled per failure in a row, `jitter` (0 to 1) the app's, 5 min at most. */
LANTERN_API uint32_t lantern_event_stream_state_reconnect_delay_ms(
    const lantern_event_stream_state* state, double jitter);

/* An event of § 18.2 the client reads, of a schema it reads; borrowed for
 * the call. `data` is its JSON, for the lantern_read_*_event() functions. */
typedef struct lantern_stream_event
{
    size_t struct_size;
    lantern_event_kind kind;
    lantern_str id;
    lantern_str data;
} lantern_stream_event;
typedef struct lantern_event_callbacks
{
    size_t struct_size;
    void* user;
    /* Each event; false closes the stream. Required. */
    bool (*on_event)(void* user, const lantern_stream_event* event);
    /* A heartbeat: the stream is alive. Optional. */
    bool (*on_heartbeat)(void* user);
} lantern_event_callbacks;
/* § 18.1: the stream from the state's last id on, until the server ends
 * it, a callback stops it, or the transport is cut (its read timeout is
 * what notices a silent stream: lantern_client_event_silence_limit()).
 * `platform` NULL: the configuration's. A 410 forgets the position. */
LANTERN_API lantern_status lantern_client_events(lantern_client* client, lantern_event_stream_state* state,
    const lantern_event_callbacks* callbacks, const char* platform, lantern_error* error);
/* § 18.3: the events after `since` (the changes' `events`), as soon as one
 * comes or after `wait` seconds (lowered to limits.wait). */
LANTERN_API lantern_status lantern_client_wait_changes(lantern_client* client, const char* since,
    uint32_t wait, const char* platform, lantern_changes** out, lantern_error* error);
/* Seconds: twice the server's heartbeat, after which a stream is dead. */
LANTERN_API uint32_t lantern_client_event_silence_limit(const lantern_client* client);

/* Each event's document, with the `schema` rule (LANTERN_ABSENT: ignore it). */
typedef struct lantern_library_event lantern_library_event;
typedef struct lantern_request_event lantern_request_event;
typedef struct lantern_pairing_event lantern_pairing_event;
typedef struct lantern_save_event lantern_save_event;
typedef struct lantern_sync_event lantern_sync_event;
typedef struct lantern_shutdown_event lantern_shutdown_event;
LANTERN_API lantern_status lantern_read_library_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_library_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_request_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_request_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_pairing_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_pairing_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_save_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_save_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_sync_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_sync_event** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_shutdown_event(const char* data, size_t size,
    const lantern_allocator* allocator, lantern_shutdown_event** out, lantern_error* error);
LANTERN_API void lantern_library_event_free(lantern_library_event* event);
LANTERN_API void lantern_request_event_free(lantern_request_event* event);
LANTERN_API void lantern_pairing_event_free(lantern_pairing_event* event);
LANTERN_API void lantern_save_event_free(lantern_save_event* event);
LANTERN_API void lantern_sync_event_free(lantern_sync_event* event);
LANTERN_API void lantern_shutdown_event_free(lantern_shutdown_event* event);
LANTERN_API size_t lantern_library_event_get_families_count(const lantern_library_event* event);
LANTERN_API lantern_str lantern_library_event_get_families_at(
    const lantern_library_event* event, size_t index);
LANTERN_API size_t lantern_library_event_get_platforms_count(const lantern_library_event* event);
LANTERN_API lantern_str lantern_library_event_get_platforms_at(
    const lantern_library_event* event, size_t index);
LANTERN_API lantern_str lantern_request_event_get_id(const lantern_request_event* event);
LANTERN_API lantern_str lantern_request_event_get_platform(const lantern_request_event* event);
LANTERN_API lantern_str lantern_request_event_get_title_id(const lantern_request_event* event);
/* Empty when deleted. */
LANTERN_API lantern_str lantern_request_event_get_status(const lantern_request_event* event);
LANTERN_API bool lantern_request_event_get_deleted(const lantern_request_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_id(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_code(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_device(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_key(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_pairing_event_get_expires(const lantern_pairing_event* event);
LANTERN_API lantern_str lantern_save_event_get_platform(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_title_id(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_save_id(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_created(const lantern_save_event* event);
LANTERN_API lantern_str lantern_save_event_get_device(const lantern_save_event* event);
LANTERN_API lantern_str lantern_sync_event_get_collection(const lantern_sync_event* event);
LANTERN_API uint64_t lantern_sync_event_get_rev(const lantern_sync_event* event);
/* Seconds before connecting again; false when the event gives none. */
LANTERN_API bool lantern_shutdown_event_get_retry(const lantern_shutdown_event* event, uint64_t* out);

/* ------------------------------------------- Mirrors and peers (§ 19) */

/* A server whose grants a peer takes: its uid and its grant key (the
 * handshake's peers.key, lantern_grant_key_of()). */
typedef struct lantern_grant_key
{
    const char* uid;
    uint8_t key[32];
} lantern_grant_key;
/* What a grant says, once it verified. */
typedef struct lantern_grant_claims
{
    size_t struct_size;
    int64_t exp;
    uint8_t sha256[32];
    uint64_t size;
    char uid[37];
} lantern_grant_claims;
/* A server's grant key, from its handshake. */
LANTERN_API lantern_status lantern_grant_key_of(
    const lantern_handshake* handshake, uint8_t out[32], lantern_error* error);
/* L-19.4-1, a peer's check: the grant verifies by the key of the server it
 * names (one of `servers`), its `exp` is not past at `now` (Unix seconds),
 * its file is `sha256`. Anything else is LANTERN_ERROR_REFUSED (403). */
LANTERN_API lantern_status lantern_verify_grant(const char* grant, const uint8_t sha256[32], int64_t now,
    const lantern_grant_key* servers, size_t server_count, lantern_grant_claims* out, lantern_error* error);
/* § 19.3: a grant for a file the caller may read, for a peer. */
LANTERN_API lantern_status lantern_client_grant(
    lantern_client* client, const uint8_t sha256[32], lantern_grant** out, lantern_error* error);
/* § 19.2: the file from a mirror (nothing of the server's sent to it),
 * checked by `target`; or each mirror in turn, then the server. */
LANTERN_API lantern_status lantern_client_download_from_mirror(lantern_client* client, const char* mirror,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);
LANTERN_API lantern_status lantern_client_download_with_mirrors(lantern_client* client,
    const lantern_mirror* const* mirrors, size_t mirror_count, const lantern_download_target* target,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);
/* § 19.4: whether a peer holds the file (HEAD), and the file from it, with
 * the grant alone. */
LANTERN_API lantern_status lantern_client_peer_holds(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_grant* grant, bool* holds, lantern_error* error);
LANTERN_API lantern_status lantern_client_download_from_peer(lantern_client* client,
    const lantern_peer_endpoint* peer, const lantern_grant* grant, const lantern_download_target* target,
    lantern_download_state* state, lantern_download_sink* sink, lantern_error* error);
/* ----------------------------------------- Differential updates (§ 22) */

/* A chunk index (§ 22.1), read and checked as L-22.3-1 asks: owned. Since
 * API 6 (draft 0.7), like everything below. */
typedef struct lantern_chunk_index lantern_chunk_index;
LANTERN_API void lantern_chunk_index_free(lantern_chunk_index* index);
/* The whole file's size and SHA-256, and the chunker's size (`lantern-cdc-1`,
 * 64 KiB to 4 MiB). */
LANTERN_API uint64_t lantern_chunk_index_size(const lantern_chunk_index* index);
LANTERN_API void lantern_chunk_index_sha256(const lantern_chunk_index* index, uint8_t out[32]);
LANTERN_API uint64_t lantern_chunk_index_chunker_size(const lantern_chunk_index* index);
LANTERN_API size_t lantern_chunk_index_count(const lantern_chunk_index* index);
/* The chunk at `at`, in the file's order: false when out of range. */
LANTERN_API bool lantern_chunk_index_at(
    const lantern_chunk_index* index, size_t at, uint32_t* size, uint8_t sha256[32]);
/* The index of the file of `sha256` and `file_size` from the bytes read at
 * `chunks`'s url (NULL: an index asked for by the file's SHA-256, which has
 * no `chunks` to compare with). LANTERN_ABSENT for a schema above 1 or a
 * chunker unknown here: read the file whole; an error for an index that is
 * not usable (L-22.3-1). */
LANTERN_API lantern_status lantern_read_chunk_index(const char* bytes, size_t size,
    const lantern_app_chunks* chunks, const uint8_t sha256[32], uint64_t file_size,
    const lantern_allocator* allocator, lantern_chunk_index** out, lantern_error* error);
/* § 22.1: the index `chunks` (an app's or a package's) points to, within its
 * size, checked against `chunks` and `target` (the file's size and SHA-256);
 * LANTERN_ABSENT as above. */
LANTERN_API lantern_status lantern_client_chunk_index(lantern_client* client,
    const lantern_app_chunks* chunks, const lantern_download_target* target, lantern_chunk_index** out,
    lantern_error* error);
/* GET <base>/v1/chunks/sha256/{hex} (family LANTERN_FAMILY_DELTAS): the index
 * of a file the app holds, by its SHA-256; `file_size` is the file's. */
LANTERN_API lantern_status lantern_client_chunk_index_of(lantern_client* client, const uint8_t sha256[32],
    uint64_t file_size, lantern_chunk_index** out, lantern_error* error);

/* Bytes the app holds of an older version of the file, borrowed for the call. */
typedef struct lantern_seed
{
    const uint8_t* bytes;
    size_t size;
} lantern_seed;
/* A peer asked for ranges, with the grant for this file (lantern_client_grant). */
typedef struct lantern_delta_peer
{
    size_t struct_size;
    const lantern_peer_endpoint* endpoint;
    const lantern_grant* grant;
} lantern_delta_peer;
typedef struct lantern_delta_options
{
    size_t struct_size;
    /* Asked first (8 at most), then the mirrors in turn (8), then the server;
     * what fails is dropped (L-19.1-3). */
    const lantern_delta_peer* peers;
    size_t peer_count;
    const lantern_mirror* const* mirrors;
    size_t mirror_count;
    /* Chunks to read are joined into one range when at most this many bytes
     * of chunks found in a seed lie between them (Annex B.13); used when
     * `has_gap`, 16 KiB otherwise. */
    bool has_gap;
    uint64_t gap;
} lantern_delta_options;
typedef struct lantern_delta_report
{
    size_t struct_size;
    /* Bytes taken from the seeds, and bytes read as ranges and verified. */
    uint64_t from_seeds;
    uint64_t from_ranges;
    uint32_t requests;
    /* The index could not be used, or a source failed: the file was read
     * whole (L-22.3-4). */
    bool whole_file;
} lantern_delta_report;
/* § 22.3: `target` put together from `seeds` and ranges of the file read from
 * the options' peers and mirrors, then the server; each chunk is checked by
 * its SHA-256 and the file by the target's before the call succeeds, nothing
 * past the file's size is written, nothing past a range asked is read. The
 * sink is written in the file's order. An index that cannot be used, a
 * source that fails or a chunk that does not match: the sink is emptied
 * (restart) and the file read whole; an error only when that fails too.
 * To resume an interrupted run, keep the bytes already written (a verified
 * prefix) and pass them as one more seed: the chunks found there are not
 * read again, and are still checked (Annex B.4).
 * `options` and `report` may be NULL. */
LANTERN_API lantern_status lantern_client_download_with_seeds(lantern_client* client,
    const lantern_download_target* target, const lantern_app_chunks* chunks, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);
/* The same with an index already read (kept by the app, say). */
LANTERN_API lantern_status lantern_client_download_with_index(lantern_client* client,
    const lantern_download_target* target, const lantern_chunk_index* index, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);

/* 10/8, 172.16/12, 192.168/16, fc00::/7 or fe80::/10, written as an address. */
LANTERN_API bool lantern_is_private_host(const char* host);
/* The discovery datagram asking for the peers too. */
LANTERN_API lantern_str lantern_discovery_request_peers(void);
LANTERN_API lantern_status lantern_read_peer_datagram(const uint8_t* bytes, size_t size,
    const lantern_allocator* allocator, lantern_peer_reply** out, lantern_error* error);
/* Whether a peer takes the grants of the server of `uid`. */
LANTERN_API bool lantern_peer_serves(const lantern_peer_reply* reply, const char* uid);
LANTERN_API lantern_status lantern_peer_blob_url(const lantern_peer_endpoint* peer, const uint8_t sha256[32],
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* The peer's side: what a console that shares its files answers, without
 * networking of its own. The app's HTTP server asks the gate, then streams
 * the file the answer names. Not thread-safe: one call at a time. */
typedef struct lantern_held_files_callbacks
{
    size_t struct_size;
    void* user;
    /* The size of the file of that SHA-256 the console holds whole (an app
     * or a homebrew package, checked against its server's document, never
     * a save); false when it holds none. Required. */
    bool (*size_of)(void* user, const uint8_t sha256[32], uint64_t* size);
    void (*release)(void* user);
} lantern_held_files_callbacks;
typedef struct lantern_peer_limits
{
    size_t struct_size;
    uint32_t slots; /* downloads at once, 1 to 8; 0: 2 */
    uint32_t per_second; /* requests per address; 0: 10 */
    const char* base; /* NULL: "/lantern" */
} lantern_peer_limits;
typedef struct lantern_peer_request
{
    size_t struct_size;
    const char* method; /* GET or HEAD */
    const char* target; /* the path and query, as received */
    const char* grant; /* Lantern-Grant */
    const char* range;
    const char* if_range;
    const char* remote_address;
} lantern_peer_request;
typedef struct lantern_peer_gate lantern_peer_gate;
typedef struct lantern_peer_answer lantern_peer_answer;
/* `servers` (copied): those the console paired with. `clock` NULL: the
 * system's. */
LANTERN_API lantern_status lantern_peer_gate_create(const lantern_grant_key* servers, size_t server_count,
    const lantern_held_files_callbacks* files, lantern_clock* clock, const lantern_peer_limits* limits,
    const lantern_allocator* allocator, lantern_peer_gate** out, lantern_error* error);
LANTERN_API void lantern_peer_gate_free(lantern_peer_gate* gate);
/* While the user allows sharing: off, every request is 403. */
LANTERN_API void lantern_peer_gate_set_enabled(lantern_peer_gate* gate, bool enabled);
LANTERN_API uint32_t lantern_peer_gate_active(const lantern_peer_gate* gate);
LANTERN_API lantern_status lantern_peer_gate_handle(lantern_peer_gate* gate,
    const lantern_peer_request* request, lantern_peer_answer** out, lantern_error* error);
/* A download ended (served, or cut): its slot back. */
LANTERN_API void lantern_peer_gate_release(lantern_peer_gate* gate);
LANTERN_API void lantern_peer_answer_free(lantern_peer_answer* answer);
LANTERN_API uint16_t lantern_peer_answer_status(const lantern_peer_answer* answer);
/* A problem document, or empty. */
LANTERN_API lantern_str lantern_peer_answer_body(const lantern_peer_answer* answer);
/* Whether to send the file's bytes [offset, offset + length) (never for HEAD). */
LANTERN_API bool lantern_peer_answer_serve(const lantern_peer_answer* answer);
LANTERN_API void lantern_peer_answer_sha256(const lantern_peer_answer* answer, uint8_t out[32]);
LANTERN_API uint64_t lantern_peer_answer_offset(const lantern_peer_answer* answer);
LANTERN_API uint64_t lantern_peer_answer_length(const lantern_peer_answer* answer);
LANTERN_API uint64_t lantern_peer_answer_size(const lantern_peer_answer* answer);
LANTERN_API uint32_t lantern_peer_answer_retry_after(const lantern_peer_answer* answer);
/* A slot was taken: lantern_peer_gate_release() once the bytes are sent. */
LANTERN_API bool lantern_peer_answer_slot(const lantern_peer_answer* answer);
/* The headers to send (Content-Type, Content-Length, and for a file
 * Accept-Ranges, ETag, Repr-Digest, Content-Range). */
LANTERN_API size_t lantern_peer_answer_header_count(const lantern_peer_answer* answer);
LANTERN_API bool lantern_peer_answer_header_at(
    const lantern_peer_answer* answer, size_t index, lantern_header* out);

/* --------------------------------------------------------- Sync (§ 20) */

/* What the user agreed to, per console profile and server (§ 20.1): the
 * app asks, keeps it with the generation, gives both back at start. */
typedef struct lantern_sync_consent
{
    size_t struct_size;
    bool sync; /* wishes, and reading the collections */
    bool installed; /* what this console has installed may leave it */
} lantern_sync_consent;
LANTERN_API lantern_status lantern_client_set_sync_consent(lantern_client* client,
    const lantern_sync_consent* consent, const char* generation, lantern_error* error);
LANTERN_API void lantern_client_get_sync_consent(const lantern_client* client, lantern_sync_consent* out);
/* The account's generation as the client last read it: kept with the consent. */
LANTERN_API lantern_str lantern_client_sync_generation(const lantern_client* client);
/* Nothing of sync before consent (LANTERN_ERROR_REFUSED); a generation
 * other than the one kept turns sync off (REFUSED): ask the user again. */
LANTERN_API lantern_status lantern_client_sync_state(
    lantern_client* client, lantern_sync_state** out, lantern_error* error);
/* With `has_since`, the items changed after that rev (410: read it whole). */
LANTERN_API lantern_status lantern_client_sync_items(lantern_client* client, const char* collection,
    bool has_since, uint64_t since, const lantern_page_query* page, lantern_sync_collection** out,
    lantern_error* error);
/* An item to write, or to merge (frozen). */
typedef struct lantern_sync_item_input
{
    const char* key;
    const char* value; /* its JSON; NULL for a deletion */
    bool deleted;
    const char* updated; /* a sync time, lantern_format_sync_time() */
} lantern_sync_item_input;
/* PATCH: merged by § 20.4's rule. With `has_if_match`, all or nothing:
 * LANTERN_CODE_PRECONDITION_FAILED when the collection's rev changed. */
LANTERN_API lantern_status lantern_client_sync_write(lantern_client* client, const char* collection,
    const lantern_sync_item_input* items, size_t count, bool has_if_match, uint64_t if_match,
    lantern_sync_collection** out, lantern_error* error);
/* A collection, or every one with NULL. */
LANTERN_API lantern_status lantern_client_sync_delete(
    lantern_client* client, const char* collection, lantern_error* error);
/* "wishes", "installed". */
LANTERN_API bool lantern_is_sync_collection(const char* name);
/* A sync time ("2026-10-30T09:12:03.250Z", or without milliseconds) in
 * milliseconds since the Unix epoch; false for another form. */
LANTERN_API bool lantern_parse_sync_time(const char* text, int64_t* milliseconds);
/* Written to the millisecond, and a NUL. */
LANTERN_API void lantern_format_sync_time(int64_t milliseconds, char out[32]);
/* § 2.3's canonical JSON (RFC 8785), what § 20.4's merge rule compares:
 * no space, members sorted by their names as UTF-16 code units, only what
 * JSON must escape escaped, numbers as ECMAScript writes them (since
 * draft 0.7, API 6: before, keys were sorted by their UTF-8 bytes and
 * numbers kept as written). */
LANTERN_API lantern_status lantern_canonical_json(const char* json, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
typedef struct lantern_sync_merge
{
    size_t struct_size;
    bool replaced; /* the item sent is the one kept */
    int64_t updated; /* its `updated` as kept, milliseconds */
} lantern_sync_merge;
/* § 20.4's rule: `have` the item kept (NULL: none), `sent` the one sent,
 * `now` the server's time (milliseconds), `skew` its auth.skew (seconds). */
LANTERN_API lantern_status lantern_sync_merge_items(const lantern_sync_item_input* have,
    const lantern_sync_item_input* sent, int64_t now, int64_t skew, lantern_sync_merge* out,
    lantern_error* error);
/* A wish's value, its key ("<platform>/<title_id>"), and one read back. */
typedef struct lantern_wish_input
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* name;
    const char* note;
} lantern_wish_input;
LANTERN_API lantern_status lantern_write_wish(const lantern_wish_input* wish,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_wish(const char* value, size_t size,
    const lantern_allocator* allocator, lantern_wish** out, lantern_error* error);
LANTERN_API lantern_status lantern_wish_key(const char* platform, const char* title_id,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
/* A device's `installed` value, written and read. */
typedef struct lantern_installed_input
{
    size_t struct_size;
    const char* device;
    const char* platform;
    const lantern_installed_app* apps;
    size_t app_count;
    const lantern_installed_homebrew* homebrew;
    size_t homebrew_count;
} lantern_installed_input;
typedef struct lantern_installed_value lantern_installed_value;
LANTERN_API lantern_status lantern_write_installed(const lantern_installed_input* installed,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_read_installed(const char* value, size_t size,
    const lantern_allocator* allocator, lantern_installed_value** out, lantern_error* error);
LANTERN_API void lantern_installed_value_free(lantern_installed_value* installed);
LANTERN_API lantern_str lantern_installed_value_get_device(const lantern_installed_value* installed);
LANTERN_API lantern_str lantern_installed_value_get_platform(const lantern_installed_value* installed);
LANTERN_API size_t lantern_installed_value_get_app_count(const lantern_installed_value* installed);
/* Its texts borrowed from `installed`. */
LANTERN_API bool lantern_installed_value_get_app(
    const lantern_installed_value* installed, size_t index, lantern_installed_app* out);
LANTERN_API size_t lantern_installed_value_get_homebrew_count(const lantern_installed_value* installed);
LANTERN_API bool lantern_installed_value_get_homebrew(
    const lantern_installed_value* installed, size_t index, lantern_installed_homebrew* out);

/* --------------------------- Encrypted save backups (§ 9.4, e2e-1) */

#define LANTERN_SAVE_SCHEME "lantern-save-e2e-1"
#define LANTERN_SAVE_HEADER_SIZE 88
#define LANTERN_SAVE_CHUNK_SIZE 65536

/* The user's save key: made once, carried to their other devices as a
 * recovery phrase or a QR code, never sent to a server. A secret: keep its
 * bytes where the system protects keys. Wiped when freed. */
typedef struct lantern_save_key lantern_save_key;
LANTERN_API lantern_status lantern_save_key_generate(
    lantern_random* random, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
LANTERN_API lantern_status lantern_save_key_from_bytes(const uint8_t bytes[32],
    const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
/* As the user typed it (case, spaces, dashes ignored): REFUSED when its
 * check does not match. */
LANTERN_API lantern_status lantern_save_key_from_phrase(
    const char* phrase, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
/* A QR code's text, "LANTERN-SAVE-KEY-1:" and 56 symbols. */
LANTERN_API lantern_status lantern_save_key_from_qr(
    const char* text, const lantern_allocator* allocator, lantern_save_key** out, lantern_error* error);
LANTERN_API void lantern_save_key_free(lantern_save_key* key);
LANTERN_API void lantern_save_key_bytes(const lantern_save_key* key, uint8_t out[32]);
/* 16 lower-case hex digits, and a NUL: the key id a backup names. */
LANTERN_API void lantern_save_key_id_text(const lantern_save_key* key, char out[17]);
/* "96PA-S67D-…" (69 characters and a NUL): shown only when asked. */
LANTERN_API void lantern_save_key_phrase(const lantern_save_key* key, char out[70]);
/* The QR code's text (75 characters and a NUL). */
LANTERN_API void lantern_save_key_qr_text(const lantern_save_key* key, char out[76]);
/* Chunks of an archive (1 at least), and its backup's size: 88 + n + 16 × chunks. */
LANTERN_API uint64_t lantern_save_chunk_count(uint64_t archive_size);
LANTERN_API uint64_t lantern_encrypted_save_size(uint64_t archive_size);
/* A new backup's header (a new file key per backup): kept to resume. */
LANTERN_API lantern_status lantern_make_save_header(const lantern_save_key* key, lantern_random* random,
    uint8_t out[LANTERN_SAVE_HEADER_SIZE], lantern_error* error);
/* The same, the file key and wrap nonce given: the test vectors' way. */
LANTERN_API void lantern_make_save_header_with(const lantern_save_key* key, const uint8_t file_key[32],
    const uint8_t wrap_nonce[24], uint8_t out[LANTERN_SAVE_HEADER_SIZE]);
/* The key id a backup needs, from its first 16 bytes at least. */
LANTERN_API lantern_status lantern_save_backup_key_id(
    const uint8_t* backup, size_t size, char out[17], lantern_error* error);
/* An archive's encrypted bytes, as an upload source for
 * lantern_client_upload_resumable(); `archive` (the archive in clear,
 * `archive_size` bytes) is borrowed and must outlive it; the key is copied. */
LANTERN_API lantern_status lantern_encrypting_source_create(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], lantern_upload_source* archive, uint64_t archive_size,
    const lantern_allocator* allocator, lantern_upload_source** out, lantern_error* error);
/* Size, SHA-256 (the archive read once) and `encryption` of the upload's
 * request; its texts live as long as the source. USAGE for another source. */
LANTERN_API lantern_status lantern_encrypting_source_describe(
    lantern_upload_source* source, lantern_upload_request* request, lantern_error* error);
/* Opens a backup as it downloads: `out` gets each chunk once it opened.
 * `out` is borrowed; the key is copied. */
LANTERN_API lantern_status lantern_decrypting_sink_create(const lantern_save_key* key,
    lantern_download_sink* out, const lantern_allocator* allocator, lantern_download_sink** sink,
    lantern_error* error);
/* The end: only now, if it succeeds, is what `out` got the archive. */
LANTERN_API lantern_status lantern_decrypting_sink_finish(lantern_download_sink* sink, lantern_error* error);
LANTERN_API uint64_t lantern_decrypting_sink_archive_bytes(const lantern_download_sink* sink);
/* A whole backup in memory, both ways (its bytes in a lantern_string). */
LANTERN_API lantern_status lantern_encrypt_save(const lantern_save_key* key,
    const uint8_t header[LANTERN_SAVE_HEADER_SIZE], const uint8_t* archive, size_t size,
    const lantern_allocator* allocator, lantern_string** out, lantern_error* error);
LANTERN_API lantern_status lantern_decrypt_save(const lantern_save_key* key, const uint8_t* backup,
    size_t size, lantern_download_sink* out, lantern_error* error);
/* The primitives, for the test vectors. */
LANTERN_API bool lantern_hkdf_sha256(const uint8_t* salt, size_t salt_size, const uint8_t* ikm,
    size_t ikm_size, const uint8_t* info, size_t info_size, uint8_t* out, size_t out_size);
LANTERN_API void lantern_hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t out[32]);
/* `sealed` gets size + 16 bytes; `plain` of open() sealed_size - 16. */
LANTERN_API lantern_status lantern_xchacha20poly1305_seal(const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t* aad, size_t aad_size, const uint8_t* plain, size_t size, uint8_t* sealed,
    lantern_error* error);
LANTERN_API lantern_status lantern_xchacha20poly1305_open(const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t* aad, size_t aad_size, const uint8_t* sealed, size_t sealed_size, uint8_t* plain,
    lantern_error* error);

/* A sink's own functions, for a source that pushes into one (a static
 * library's files, below). */
LANTERN_API lantern_status lantern_download_sink_write(
    lantern_download_sink* sink, const uint8_t* bytes, size_t size, lantern_error* error);
LANTERN_API lantern_status lantern_download_sink_restart(lantern_download_sink* sink, lantern_error* error);

/* ------------------------------------------- Static libraries (§ 21) */

/* Where a static library's files come from: over HTTP, or the app's own
 * files (a USB key, an SD card). */
typedef struct lantern_static_files_callbacks
{
    size_t struct_size;
    void* user;
    /* Streams the file at `path` (relative to the root, checked) into
     * `sink` from `offset` on (or calls lantern_download_sink_restart()
     * and gives it whole); *found false when there is no such file. */
    lantern_status (*read)(
        void* user, lantern_str path, uint64_t offset, lantern_download_sink* sink, bool* found);
    void (*release)(void* user);
} lantern_static_files_callbacks;
typedef struct lantern_static_files lantern_static_files;
LANTERN_API lantern_status lantern_static_files_create(const lantern_static_files_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_static_files** out, lantern_error* error);
/* `root`: "https://lea.example.org/library/" (HTTP on loopback only),
 * through `transport` (borrowed): no token, no signature. */
LANTERN_API lantern_status lantern_static_files_create_http(lantern_transport* transport, const char* root,
    const char* user_agent, const lantern_allocator* allocator, lantern_static_files** out,
    lantern_error* error);
LANTERN_API void lantern_static_files_free(lantern_static_files* files);
/* § 21.1: a path relative to the root. */
LANTERN_API bool lantern_is_static_path(const char* path);

/* A library of files, read as a server is (`files` borrowed). */
typedef struct lantern_static_library lantern_static_library;
/* Reads lantern.json: LANTERN_ABSENT for a newer schema. */
LANTERN_API lantern_status lantern_static_library_open(lantern_static_files* files,
    const lantern_limits* limits, const lantern_allocator* allocator, lantern_static_library** out,
    lantern_error* error);
LANTERN_API void lantern_static_library_free(lantern_static_library* library);
/* Borrowed. */
LANTERN_API const lantern_handshake* lantern_static_library_handshake(const lantern_static_library* library);
/* A page, from the first (cursor NULL) or the previous page's `next`. */
LANTERN_API lantern_status lantern_static_library_apps(lantern_static_library* library, const char* platform,
    const char* cursor, lantern_apps_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_titles(lantern_static_library* library,
    const char* platform, const char* cursor, lantern_titles** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_homebrew(lantern_static_library* library,
    const char* platform, const char* cursor, lantern_homebrew_page** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_title(lantern_static_library* library, const char* platform,
    const char* title_id, lantern_title** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_homebrew_entry(lantern_static_library* library,
    const char* platform, const char* id, lantern_homebrew** out, lantern_error* error);
/* None when the title has no file of them. */
LANTERN_API lantern_status lantern_static_library_cheats(lantern_static_library* library,
    const char* platform, const char* title_id, lantern_cheat_sets** out, lantern_error* error);
LANTERN_API lantern_status lantern_static_library_cheat_text(lantern_static_library* library,
    const lantern_cheat_set* set, lantern_string** out, lantern_error* error);
/* A file (`target.url` the document's relative `file`), checked. */
LANTERN_API lantern_status lantern_static_library_download(lantern_static_library* library,
    const lantern_download_target* target, lantern_download_state* state, lantern_download_sink* sink,
    lantern_error* error);
/* Lists of documents a static library computes. */
typedef struct lantern_app_list lantern_app_list;
LANTERN_API size_t lantern_app_list_count(const lantern_app_list* list);
LANTERN_API const lantern_app* lantern_app_list_at(const lantern_app_list* list, size_t index);
LANTERN_API void lantern_app_list_free(lantern_app_list* list);
typedef struct lantern_homebrew_list lantern_homebrew_list;
LANTERN_API size_t lantern_homebrew_list_count(const lantern_homebrew_list* list);
LANTERN_API const lantern_homebrew* lantern_homebrew_list_at(const lantern_homebrew_list* list, size_t index);
LANTERN_API void lantern_homebrew_list_free(lantern_homebrew_list* list);
/* § 6.3 over the whole listing of `platform`, on the device (L-21.3-2). */
LANTERN_API lantern_status lantern_static_library_missing(lantern_static_library* library,
    const char* platform, const lantern_missing_request* request, lantern_app_list** out,
    lantern_error* error);
/* § 8.5: the entries whose build is above the one installed. */
LANTERN_API lantern_status lantern_static_library_homebrew_updates(lantern_static_library* library,
    const char* platform, const lantern_homebrew_updates_request* request, lantern_homebrew_list** out,
    lantern_error* error);

/* § 22 over files: the index at `chunks`'s path (a path below the root),
 * and the update put together from `seeds` and the ranges of the library's
 * file; any failure reads the whole file. Only `gap` of `options` is used.
 * Since API 6. */
LANTERN_API lantern_status lantern_static_library_chunk_index(lantern_static_library* library,
    const lantern_app_chunks* chunks, const lantern_download_target* target, lantern_chunk_index** out,
    lantern_error* error);
LANTERN_API lantern_status lantern_static_library_download_with_seeds(lantern_static_library* library,
    const lantern_download_target* target, const lantern_app_chunks* chunks, const lantern_seed* seeds,
    size_t seed_count, lantern_download_sink* sink, const lantern_delta_options* options,
    lantern_delta_report* report, lantern_error* error);

/* § 21.3: what an address is. The origin's /.well-known/lantern, when it
 * answers a server's handshake (one without `static`), makes it that
 * server; else <address>/lantern.json, when it answers a handshake with
 * `static`, makes it a static library whose root is the address. Errors,
 * documents of a newer schema or not JSON, and a document of the other kind
 * are passed over (L-21.3-3): LANTERN_ABSENT when it is neither. Since
 * API 6. */
typedef int32_t lantern_library_kind;
enum
{
    LANTERN_LIBRARY_SERVER = 0,
    LANTERN_LIBRARY_STATIC = 1
};
typedef struct lantern_found_library lantern_found_library;
LANTERN_API lantern_status lantern_find_library(lantern_transport* transport, const char* address,
    const char* user_agent, const lantern_limits* limits, const lantern_allocator* allocator,
    lantern_found_library** out, lantern_error* error);
LANTERN_API void lantern_found_library_free(lantern_found_library* found);
LANTERN_API lantern_library_kind lantern_found_library_kind(const lantern_found_library* found);
/* A server's origin; a static library's root, ending with "/". Borrowed. */
LANTERN_API lantern_str lantern_found_library_root(const lantern_found_library* found);
/* Borrowed. */
LANTERN_API const lantern_handshake* lantern_found_library_handshake(const lantern_found_library* found);

/* ------------------------------------------------- Canonical JSON (§ 2.3) */

/* One JSON number, as the document wrote it, written as ECMAScript writes
 * numbers (RFC 8785): `1.0` is `1`, `1e21` is `1e+21`. An error for text
 * that is not a JSON number, or one beyond a double's range. See also
 * lantern_canonical_json(). Since API 6. */
LANTERN_API lantern_status lantern_canonical_number(
    const char* number, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* ------------------------------------------ Deleting an account (§ 5.7) */

/* Everything the account holds goes (L-5.7-7): `confirm` is its name as
 * the user typed it again; the caller's own is refused (409). */
LANTERN_API lantern_status lantern_client_admin_delete_user(
    lantern_client* client, const char* name, const char* confirm, lantern_error* error);

/* ------------------------------------------------------ The server (§ 17) */

/* Lantern Core, served: the server core of the C++ library, no HTTP framework
 * and no socket of its own (cpp/include/lantern/server.hpp). An HTTP server of
 * the app's (a console's, an embedded one, libmicrohttpd, a few lines of
 * sockets: examples/demo_server.c) hands lantern_server_handle() each request
 * as it parsed it, and sends the answer it gets back.
 *
 * What it serves is the handshake (`/.well-known/lantern` and <base>/v1),
 * the platforms, the apps with their filters, sorts, pages and cursors, what
 * a device is missing, and the files with `Range` and `Repr-Digest`, errors
 * as problem+json, validators and caching headers, gzip, CORS and
 * Strict-Transport-Security. The library, the apps and their files, is the
 * app's: callbacks, as for a client's stores. Since API 10, with an account
 * store (below) it also takes tokens, pairs devices (a code, an invitation, a
 * device key), checks signed requests and offers the administration API with
 * its invitations; without one every caller is anonymous and the server
 * offers `library` alone. Titles (with their images) and sections, when the
 * library's callbacks give them, since API 11. Since API 8; accounts since
 * API 10. */

/* What lantern_library_callbacks.apps() is asked for (§ 6.2). The server
 * applies every one itself, so a library may ignore them; empty strings: not
 * narrowed. */
typedef struct lantern_apps_filter
{
    size_t struct_size;
    lantern_str platform;
    lantern_str type;
    lantern_str format;
    lantern_str title_id;
    lantern_str q; /* a part of the name, ignoring case */
} lantern_apps_filter;

/* An app (§ 6.1) the library serves: the document's members, as the library
 * knows them. `file_name` is where its package is read from: the file
 * callback is asked for it, and the app's `file` becomes
 * <base>/v1/files/<file_name> (letters, digits and `.`, `_`, `-`, `~` only). */
typedef struct lantern_app_include
{
    const char* app_id;
    uint64_t version_code;
} lantern_app_include;
typedef struct lantern_app_entry
{
    size_t struct_size;
    const char* id; /* what the server's `missing` and cursors say; stable */
    const char* platform;
    const char* title_id;
    const char* app_id;
    const char* type; /* "base", "update" or "dlc" */
    uint64_t version_code;
    const char* version_name;
    const char* name;
    uint64_t size; /* the package's bytes */
    const char* format;
    const char* const* requires_; /* the tokens a device must provide, 8 at most */
    size_t requires_count;
    const lantern_app_include* includes; /* the versions it contains, 16 at most */
    size_t include_count;
    uint8_t sha256[32]; /* of the package */
    const char* added; /* a UTC time: 2026-10-10T12:00:00Z */
    const char* file_name;
    bool has_installed_size;
    uint64_t installed_size;
    /* Since API 17. Other addresses of the package's bytes (§ 19.2), 8 at
     * most: "https://mirror.example.org/pack.nsp", or HTTP on a private
     * network; no token in them. */
    const char* const* mirrors;
    size_t mirror_count;
    /* Since API 17. Differential updates (§ 22): the app's package has a chunk
     * index, the library's `chunk_index` callback gives its bytes; `chunks_size`
     * and `chunks_sha256` are theirs. The server gives the index's address,
     * <base>/v1/chunks/sha256/<the package's SHA-256>, and serves it when the
     * server's option `deltas` is set (lantern_chunk_index_cut() makes one). */
    bool has_chunks;
    uint64_t chunks_size;
    uint8_t chunks_sha256[32];
} lantern_app_entry;

/* Where a library's callbacks put what they answer (copied at once). */
typedef struct lantern_platform_sink lantern_platform_sink;
/* One platform the library has something for, a served one (not `web`),
 * each once. */
LANTERN_API lantern_status lantern_platform_sink_add(lantern_platform_sink* sink, const char* platform);
typedef struct lantern_app_sink lantern_app_sink;
/* One app, every variant of every game: at least those the filter keeps.
 * USAGE (a document's member that § 6.1 or § 13 refuses) leaves the sink as
 * it was. */
LANTERN_API lantern_status lantern_app_sink_add(lantern_app_sink* sink, const lantern_app_entry* app);

/* How a file is read, where it is (a drive, a card, memory): a large file is
 * never held whole. `read` fills `out` from `offset` on as far as the file
 * goes, `*read` the bytes put, fewer than `size` only at the file's end (0
 * beyond it). `release`, when set, is called with `user` when the server is
 * done with the file. It may be called after the callback that gave the file
 * returned, from lantern_server_response_read_file(), on that call's thread. */
typedef struct lantern_file_reader_callbacks
{
    size_t struct_size;
    void* user;
    lantern_status (*read)(
        void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error);
    void (*release)(void* user);
} lantern_file_reader_callbacks;
/* A file the library serves: its size and SHA-256 are known beforehand (a
 * server hashes a file before it lists it, § 6.1). */
typedef struct lantern_file_info
{
    size_t struct_size;
    uint64_t size;
    uint8_t sha256[32];
    const char* content_type; /* NULL: "application/octet-stream" */
} lantern_file_info;
typedef struct lantern_file_sink lantern_file_sink;
/* The file asked for; not called, nothing is there under that name (404). */
LANTERN_API lantern_status lantern_file_sink_set(
    lantern_file_sink* sink, const lantern_file_info* info, const lantern_file_reader_callbacks* reader);

/* Since API 17. § 22.1, § 22.2: the chunk index of the file `reader` gives
 * (`size` bytes, read by pieces: the file is never held whole), cut by
 * lantern-cdc-1 with a chunker of `chunker_size` (a power of two from 65536
 * to 4194304; 0 chooses the smallest that keeps its chunks about 16384 at
 * most), in canonical JSON, the document a library's `chunk_index` callback
 * gives: its SHA-256 (lantern_sha256()) is the `chunks_sha256` of the apps
 * and packages of that file, its size their `chunks_size`. Make it once per
 * file and keep it. LANTERN_ERROR_USAGE for a chunker's size that is not
 * one, or a file too large for any chunker; the reader's own failure is
 * returned. */
LANTERN_API lantern_status lantern_chunk_index_cut(const lantern_file_reader_callbacks* reader, uint64_t size,
    uint64_t chunker_size, const lantern_allocator* allocator, lantern_string** out, lantern_error* error);

/* An image of a title (§ 7.1): where it is, and what is known of it. */
typedef struct lantern_image_entry
{
    size_t struct_size;
    const char* url; /* required; <base>/v1/media/<name> for an image of the library */
    bool has_width;
    uint64_t width;
    bool has_height;
    uint64_t height;
    bool has_sha256;
    uint8_t sha256[32];
    bool has_external; /* the image lives on another origin */
    bool external;
} lantern_image_entry;
typedef struct lantern_rating_entry
{
    const char* system; /* "esrb", "pegi", ... */
    const char* rating;
} lantern_rating_entry;
/* A title (§ 7.1) the library serves, its texts in the language it chose for
 * the request (`language`: what the caller's Accept-Language got). `platform`,
 * `title_id` and `name` are required. */
typedef struct lantern_title_entry
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* language;
    const char* name;
    const char* publisher;
    const char* developer;
    const char* release; /* a date: 2026-10-10 */
    const char* updated; /* a UTC time */
    const char* const* genres;
    size_t genre_count;
    const char* const* tags;
    size_t tag_count;
    bool has_players;
    bool has_players_min;
    uint64_t players_min;
    bool has_players_max;
    uint64_t players_max;
    bool has_players_online;
    bool players_online;
    bool has_players_online_max;
    uint64_t players_online_max;
    const lantern_rating_entry* ratings;
    size_t rating_count;
    const char* const* languages; /* the languages its texts exist in */
    size_t language_count;
    const char* summary;
    const char* description;
    const lantern_image_entry* icon; /* NULL: none */
    const lantern_image_entry* banner;
    const lantern_image_entry* screenshots;
    size_t screenshot_count;
    const char* video_url; /* NULL: none */
    bool video_external;
    const char* atlas;
} lantern_title_entry;
/* A shelf (§ 6.5): its id, its title and its apps' ids in order. */
typedef struct lantern_section_entry
{
    size_t struct_size;
    const char* id;
    const char* title;
    const char* const* apps;
    size_t app_count;
} lantern_section_entry;
typedef struct lantern_title_sink lantern_title_sink;
/* One title, copied at once. USAGE (a missing platform, title_id, name or
 * image url) leaves the sink as it was. */
LANTERN_API lantern_status lantern_title_sink_add(lantern_title_sink* sink, const lantern_title_entry* title);
typedef struct lantern_section_sink lantern_section_sink;
LANTERN_API lantern_status lantern_section_sink_add(
    lantern_section_sink* sink, const lantern_section_entry* section);

/* A homebrew (§ 8) the library serves, its texts in the language it chose for
 * the request (`language`). `id`, `platform`, `name`, `version`, `updated`
 * and `package` are required. */
typedef struct lantern_manifest_item
{
    const char* path; /* "/switch/app/app.nro": where the file lands */
    uint64_t size;
    uint8_t sha256[32];
} lantern_manifest_item;
typedef struct lantern_signature_entry
{
    const char* alg; /* NULL: "ed25519" */
    const char* public_key; /* base64 */
    const char* value; /* base64 */
} lantern_signature_entry;
/* One package: its bytes are the file `file_name` of <base>/v1/files/ (the
 * library's `file` callback gives them). A single file has no manifest and a
 * `path`; an archive has its manifest and no `path`. `manifest_sha256` is
 * worked out from the manifest (or the single file) when not given. */
typedef struct lantern_package_entry
{
    size_t struct_size;
    const char* format; /* "zip", "nro", ... */
    const char* file_name;
    uint64_t size;
    uint8_t sha256[32];
    bool has_manifest_sha256;
    uint8_t manifest_sha256[32];
    const char* path; /* NULL: none */
    const lantern_manifest_item* manifest;
    size_t manifest_count;
    const char* const* arch; /* NULL: every architecture */
    size_t arch_count;
    const lantern_signature_entry* signature; /* NULL: unsigned */
    bool has_signer_sha256;
    uint8_t signer_sha256[32];
    bool has_installed_size;
    uint64_t installed_size;
} lantern_package_entry;
/* Since API 20. What a package has besides `lantern_package_entry`, whose
 * struct is frozen (the others of an entry are an array, which a larger
 * struct would break): other addresses of its bytes (§ 19.2) and its chunk
 * index (§ 22.1), as `lantern_app_entry` has them. Frozen too: a new member
 * makes a new struct. */
typedef struct lantern_package_extra
{
    const char* const* mirrors; /* 8 at most, no token in them */
    size_t mirror_count;
    /* The library's `chunk_index` callback gives the index of the package's
     * SHA-256; `chunks_size` and `chunks_sha256` are the index's. The server
     * gives its address, <base>/v1/chunks/sha256/<the package's SHA-256>. */
    bool has_chunks;
    uint64_t chunks_size;
    uint8_t chunks_sha256[32];
} lantern_package_extra;
/* One member of `requires.min` (§ 8.7): its key and its value as JSON text
 * ("\"1.7.0\"", "512"). */
typedef struct lantern_requires_pair
{
    const char* key; /* "atmosphere" */
    const char* value;
} lantern_requires_pair;
typedef struct lantern_dependency_entry
{
    const char* id;
    uint64_t min_build;
} lantern_dependency_entry;
typedef struct lantern_store_entry
{
    const char* store;
    const char* id;
    const char* url;
} lantern_store_entry;
typedef struct lantern_accepted_entry
{
    bool has_sha256;
    uint8_t sha256[32];
    const char* sha1; /* NULL: none */
    const char* md5;
    const char* label;
} lantern_accepted_entry;
/* A file a port needs from the user's own copy. */
typedef struct lantern_required_data_entry
{
    const char* path;
    bool has_size;
    uint64_t size;
    const lantern_accepted_entry* accept;
    size_t accept_count;
    const char* hint;
    bool has_optional;
    bool optional;
} lantern_required_data_entry;
typedef struct lantern_port_entry
{
    const char* original_name;
    bool has_original_year;
    uint64_t original_year;
    const char* original_developer;
    const lantern_store_entry* stores;
    size_t store_count;
    const char* original_title_platform; /* NULL: no title */
    const char* original_title_id;
    const char* engine_name;
    const char* engine_version;
    const char* engine_source;
    const char* engine_license;
    const char* data_root;
    const char* assets;
    const lantern_required_data_entry* requires_data;
    size_t requires_data_count;
} lantern_port_entry;
typedef struct lantern_homebrew_entry
{
    size_t struct_size;
    const char* id;
    const char* system_id;
    const char* platform;
    const char* kind; /* "app", "port", ... (NULL: "app") */
    const char* name;
    const char* author;
    const char* const* genres;
    size_t genre_count;
    const char* const* tags;
    size_t tag_count;
    const char* version;
    uint64_t build;
    const char* license;
    const char* assets_license;
    const char* source;
    const char* language;
    const char* summary;
    const char* description;
    const lantern_image_entry* icon; /* NULL: none */
    const lantern_image_entry* screenshots;
    size_t screenshot_count;
    const char* requires_text;
    const lantern_requires_pair* requires_min;
    size_t requires_min_count;
    const char* const* requires_gpu;
    size_t requires_gpu_count;
    const lantern_dependency_entry* requires_homebrew;
    size_t requires_homebrew_count;
    const char* updated; /* a UTC time */
    const lantern_package_entry* package; /* required */
    const lantern_package_entry* packages; /* the others, one per architecture */
    size_t package_count;
    const lantern_signature_entry* signature; /* NULL: unsigned */
    const lantern_port_entry* port; /* NULL: not a port */
    const char* atlas;
    const lantern_rating_entry* ratings;
    size_t rating_count;
    /* Since API 20. The mirrors and the chunk index of `package` (NULL:
     * none) and of `packages`, one per package of it and in its order (NULL:
     * none for any; `package_count` of them otherwise). */
    const lantern_package_extra* package_extra;
    const lantern_package_extra* packages_extra;
} lantern_homebrew_entry;
typedef struct lantern_homebrew_sink lantern_homebrew_sink;
/* One entry, copied at once, with its manifests. USAGE (a missing required
 * member, a file name or a digest § 8 refuses) leaves the sink as it was. */
LANTERN_API lantern_status lantern_homebrew_sink_add(
    lantern_homebrew_sink* sink, const lantern_homebrew_entry* entry);

/* A cheat set (§ 10) the library keeps: which game and build it is for, whose
 * it is, and what its text weighs. `id`, `platform`, `title_id`, `source` and
 * `updated` are required (`build_id` and `note` may be NULL or empty); `size`
 * and `sha256` are those of the text, the file `cheat_file` gives. */
typedef struct lantern_cheat_entry
{
    size_t struct_size;
    const char* id; /* "cs_" and letters or digits: what <base>/v1/cheats/<id> names */
    const char* platform;
    const char* title_id;
    const char* build_id; /* NULL or "": a platform whose sets have none (Annex A) */
    const char* source;
    const char* note;
    const char* updated; /* a UTC time */
    uint64_t size;
    uint8_t sha256[32];
} lantern_cheat_entry;
typedef struct lantern_cheat_sink lantern_cheat_sink;
/* One set, copied at once. USAGE (a missing required member) leaves the sink
 * as it was. */
LANTERN_API lantern_status lantern_cheat_sink_add(lantern_cheat_sink* sink, const lantern_cheat_entry* set);

/* Where the library's change journal stands (§ 6.4): the epoch changes when
 * the journal starts over (a token of another epoch is too old), positions
 * grow with each change, and `oldest` is the oldest one it still answers from.
 * Copied at once; `epoch` is required (USAGE otherwise). */
typedef struct lantern_journal_position_sink lantern_journal_position_sink;
LANTERN_API lantern_status lantern_journal_position_set(
    lantern_journal_position_sink* sink, const char* epoch, uint64_t position, uint64_t oldest);
/* What changed in the apps since a position (§ 6.4): the apps added and still
 * there (as `lantern_app_sink_add` takes them), and the ids of those removed. */
typedef struct lantern_app_changes_sink lantern_app_changes_sink;
LANTERN_API lantern_status lantern_app_changes_sink_added(
    lantern_app_changes_sink* sink, const lantern_app_entry* app);
LANTERN_API lantern_status lantern_app_changes_sink_removed(lantern_app_changes_sink* sink, const char* id);
/* What changed in the titles since a position (§ 7.3): the titles added or
 * changed (as `lantern_title_sink_add` takes them) and those removed. With
 * `more` the journal gives only a part: `through` is the position that part
 * reaches, which the server seals into the `since` it gives. */
typedef struct lantern_title_changes_sink lantern_title_changes_sink;
LANTERN_API lantern_status lantern_title_changes_sink_added(
    lantern_title_changes_sink* sink, const lantern_title_entry* title);
LANTERN_API lantern_status lantern_title_changes_sink_removed(
    lantern_title_changes_sink* sink, const char* platform, const char* title_id);
LANTERN_API lantern_status lantern_title_changes_sink_more(
    lantern_title_changes_sink* sink, uint64_t through);

/* What a server serves. Every callback is called per request, from whichever
 * thread calls lantern_server_handle(): answer with what is there now. */
/* Since API 18. What changed in a library, for the event `library` (§ 18.2):
 * the `family` (`apps`, `titles`, `homebrew` or `cheats`), the platform, and
 * what a caller's rating cap reads it by: the `title_id` (apps, titles and
 * cheat sets; empty: none), or, for a homebrew entry that has no title, its own
 * `ratings`. A caller gets the event only for the changes it may see. Borrowed
 * for the call. */
typedef struct lantern_library_change
{
    size_t struct_size;
    lantern_str family;
    lantern_str platform;
    lantern_str title_id;
    const lantern_rating_entry* ratings;
    size_t rating_count;
} lantern_library_change;
/* Since API 18. Whom a library tells its changes to: the server, which hands
 * it to the library's `observe` callback while it offers events. */
typedef struct lantern_library_observer lantern_library_observer;
/* Tells the server that the library changed (§ 18.2): the event `library` goes
 * to the callers who may see a change. From any thread the library changes on,
 * but never from one of the server's own callbacks, and never once `observe`
 * has been called with NULL. */
LANTERN_API void lantern_library_observer_changed(
    lantern_library_observer* observer, const lantern_library_change* changes, size_t count);

typedef struct lantern_library_callbacks
{
    size_t struct_size;
    void* user;
    /* The platforms the library has something for (§ 4.3). */
    lantern_status (*platforms)(void* user, lantern_platform_sink* sink, lantern_error* error);
    /* The apps (§ 6.1). */
    lantern_status (*apps)(
        void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error);
    /* The package of <base>/v1/files/<name> (`name` as a client wrote it,
     * decoded): put with lantern_file_sink_set(), or nothing for a name it
     * does not have. */
    lantern_status (*file)(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error);
    void (*release)(void* user);
    /* Since API 11. Titles (§ 7), the family `titles`, offered when this is
     * set: every title, its texts in the best of `languages` it has (the
     * request's Accept-Language as written, or empty). The server narrows them
     * by platform and id itself. */
    lantern_status (*titles)(
        void* user, lantern_str languages, lantern_title_sink* sink, lantern_error* error);
    /* The image of <base>/v1/media/<name> (as `file`); not called, no image. */
    lantern_status (*media)(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error);
    /* Sections (§ 6.5), the family `sections`, offered when this is set: every
     * shelf the library curates, its title in the best of `languages`. The
     * server leaves out the apps a caller does not see and empty shelves. */
    lantern_status (*sections)(
        void* user, lantern_str languages, lantern_section_sink* sink, lantern_error* error);
    /* Since API 12. The change journal (§ 6.4), the family `changes` and the
     * `titles/changes` of the titles: offered when all three are set (without
     * them, `titles/changes` answers 410 to any token). The server seals the
     * positions into the `since` tokens it gives. */
    lantern_status (*journal_position)(void* user, lantern_journal_position_sink* sink, lantern_error* error);
    /* The apps' changes after position `after`; `platform` empty: every platform. */
    lantern_status (*app_changes)(void* user, uint64_t after, lantern_str platform,
        lantern_app_changes_sink* sink, lantern_error* error);
    /* The titles' changes after `after`, their texts in the best of `languages`. */
    lantern_status (*title_changes)(void* user, uint64_t after, lantern_str platform, lantern_str languages,
        lantern_title_changes_sink* sink, lantern_error* error);
    /* Since API 13. Homebrew (§ 8), the family `homebrew`, offered when this
     * is set: every entry with the manifests of its packages, its texts in the
     * best of `languages`. The packages are files of <base>/v1/files/, which
     * `file` gives like an app's. The server narrows the entries by platform,
     * kind, genre and name itself. */
    lantern_status (*homebrew)(
        void* user, lantern_str languages, lantern_homebrew_sink* sink, lantern_error* error);
    /* Since API 14. Cheat sets (§ 10), the family `cheats`, offered when
     * `cheats` is set: every set, whatever its platform and title (the server
     * narrows them by platform, title and build, and by the caller's rating
     * cap). `cheat_file` gives the text of the set of that id (as `file`;
     * not called, no text: a 404). Required with `cheats`. The server calls
     * these (and the two below) one at a time. */
    lantern_status (*cheats)(void* user, lantern_cheat_sink* sink, lantern_error* error);
    lantern_status (*cheat_file)(void* user, lantern_str id, lantern_file_sink* sink, lantern_error* error);
    /* Writes (scope `cheats.write`), taken when both are set; a library
     * without them answers 405. `write_cheat` keeps a set the server has
     * checked (§ 10, Annex A: `source` is never empty, `build_id` and `note`
     * may be empty, `text` has no control characters but tab, CR and LF): a
     * new one when `replacing` is empty, or, as the text and note of the set
     * of that id, a replacement. It puts the set kept in `sink` once, with the
     * id, the size, the SHA-256 and the time of what it keeps (the server
     * checked that no set has the same platform, title, build and source). */
    lantern_status (*write_cheat)(void* user, const lantern_cheat_write* set, lantern_str replacing,
        lantern_cheat_sink* sink, lantern_error* error);
    /* Forgets the set of that id: `*found` tells whether there was one. */
    lantern_status (*delete_cheat)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Since API 17. Differential updates (§ 22): the chunk index, in canonical
     * JSON, of the file whose SHA-256 is `sha256` (an app's or a package's
     * that has `chunks`), put with lantern_file_sink_set() (its size and
     * SHA-256 are those of the index); not called, no index (404). Only
     * asked when the server's option `deltas` is set, for a file the caller
     * may read. */
    lantern_status (*chunk_index)(
        void* user, const uint8_t sha256[32], lantern_file_sink* sink, lantern_error* error);
    /* Since API 18. Events (§ 18.2): who the library tells its changes to, when
     * it changes by itself. Called with the observer when a server that offers
     * `events` (or settles requests by itself) is made of the library, and with
     * NULL when that server is freed: the app keeps the observer and calls
     * lantern_library_observer_changed() until then, and stops before it
     * returns NULL's call. Not called: a library that never changes by itself,
     * or whose app calls lantern_server_library_changed(). */
    void (*observe)(void* user, lantern_library_observer* observer);
} lantern_library_callbacks;
typedef struct lantern_library lantern_library;
LANTERN_API lantern_status lantern_library_create(const lantern_library_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_library** out, lantern_error* error);
LANTERN_API void lantern_library_free(lantern_library* library);

/* ------------------------------------------- Accounts and devices (§ 5) */

/* Where a server keeps its accounts, the devices paired to them (each with
 * the SHA-256 of its token: the server never hands a token to the store but
 * in a pairing it keeps for one collection), the pairings waiting for their
 * user and the invitations. Either the library's own, in memory
 * (lantern_account_store_create_memory(): the app sets the accounts up), or
 * the app's callbacks over its database. A store is called from whichever
 * thread calls lantern_server_handle(): make it safe for that. Every string
 * and array a callback is given is borrowed for the call; every one it puts
 * in a sink is copied at once. A callback that fails (a status other than
 * LANTERN_OK) makes the request a 500. */

/* An account (§ 5.7): its name, its scopes (§ 4.2) and whether it may do
 * nothing. Signing in belongs to the app: an account has no password. */
typedef struct lantern_account_info
{
    size_t struct_size;
    const char* name; /* 1 to 64 letters, digits, '.', '_' and '-' */
    const char* const* scopes;
    size_t scope_count;
    bool frozen;
    int64_t created; /* Unix seconds */
} lantern_account_info;

/* A paired device and its token (§ 5.1), as kept: the token itself is not. */
typedef struct lantern_device_info
{
    size_t struct_size;
    const char* id; /* "d_" and 16 hex digits */
    const char* user; /* the account's name */
    const char* name; /* what the user calls the device */
    const char* const* scopes;
    size_t scope_count;
    bool has_key; /* the token is bound to this device key (§ 5.4) */
    uint8_t key[32];
    int64_t created; /* Unix seconds */
    bool has_expires;
    int64_t expires; /* Unix seconds */
    const lantern_rating_cap_input* rating_cap; /* NULL: none (§ 5.6) */
    const char* invitation; /* the invitation ("i_…") it came by; NULL or "": none */
} lantern_device_info;

typedef int32_t lantern_pairing_state;
enum
{
    LANTERN_PAIRING_WAITING  = 0,
    LANTERN_PAIRING_APPROVED = 1, /* decided, the token not yet collected */
    LANTERN_PAIRING_REFUSED  = 2
};

/* A pairing waiting for its user, or decided and not yet collected (§ 5.2). */
typedef struct lantern_pairing_info
{
    size_t struct_size;
    const char* poll; /* the secret address's last part: whoever has it collects the token */
    const char* id; /* names the pairing for an administrator ("pr_…"); not a secret */
    const char* code; /* "KQ4M-7TXD" */
    const char* device;
    const char* const* scopes; /* the ones asked for, known ones only */
    size_t scope_count;
    bool has_key;
    uint8_t key[32];
    int64_t created; /* Unix seconds */
    int64_t expires; /* Unix seconds: the code is good until then */
    uint32_t interval; /* seconds between two polls */
    lantern_pairing_state state;
    /* Once approved: the account, the scopes granted and the token, which only
     * waits here for its one collection (at most the code's lifetime). A secret. */
    const char* user;
    const char* const* granted;
    size_t granted_count;
    const char* token;
    bool has_token_lifetime;
    int64_t token_lifetime; /* seconds */
    bool has_polled;
    int64_t polled; /* Unix seconds of the last poll answered 202 or 200 (L-5.2-15) */
} lantern_pairing_info;

/* An invitation (§ 5.5), as kept: the code is a secret while it can be redeemed. */
typedef struct lantern_invitation_info
{
    size_t struct_size;
    const char* id; /* "i_" and letters, digits, '_' and '-' */
    const char* code; /* "MZ7Q-4KHP-XW2N-8TRD" */
    const char* user; /* the account the devices join */
    const char* const* scopes; /* a subset of the account's */
    size_t scope_count;
    int64_t expires; /* Unix seconds */
    uint32_t devices; /* how many devices may redeem it */
    uint32_t used; /* how many did */
    const lantern_rating_cap_input* rating_cap; /* NULL: none */
    const char* note;
    int64_t created; /* Unix seconds */
} lantern_invitation_info;

/* What add_pairing() answered. */
typedef int32_t lantern_pairing_added;
enum
{
    LANTERN_PAIRING_ADDED      = 0,
    LANTERN_PAIRING_FULL       = 1, /* too many are waiting: the server answers 429 */
    LANTERN_PAIRING_CODE_TAKEN = 2 /* another waiting pairing has this code: the server draws another */
};

/* What a poll of a pairing finds (§ 5.2). */
typedef int32_t lantern_pairing_poll_kind;
enum
{
    LANTERN_PAIRING_POLL_UNKNOWN  = 0, /* refused, expired, already collected or never given: 410 */
    LANTERN_PAIRING_POLL_REFUSED  = 1, /* the user said no (the pairing is forgotten): 410 */
    LANTERN_PAIRING_POLL_TOO_SOON = 2, /* polled before `interval` passed since the last answered poll: 429 */
    LANTERN_PAIRING_POLL_PENDING  = 3, /* 202 */
    LANTERN_PAIRING_POLL_APPROVED = 4 /* 200, once: the pairing is forgotten */
};
typedef struct lantern_pairing_poll_info
{
    size_t struct_size;
    lantern_pairing_poll_kind kind;
    int64_t retry_after; /* TOO_SOON: seconds until the poll is answered */
    const char* token; /* APPROVED: a secret, handed over this once */
    const char* const* scopes;
    size_t scope_count;
    bool bound; /* the token is bound to a device key */
    bool has_token_lifetime;
    int64_t token_lifetime; /* seconds */
} lantern_pairing_poll_info;

/* Where a store's callbacks put what they answer (copied at once). A call
 * that expects one answer (account(), device_of(), pairing()…) takes one add. */
typedef struct lantern_account_sink lantern_account_sink;
LANTERN_API lantern_status lantern_account_sink_add(
    lantern_account_sink* sink, const lantern_account_info* account);
typedef struct lantern_device_sink lantern_device_sink;
LANTERN_API lantern_status lantern_device_sink_add(
    lantern_device_sink* sink, const lantern_device_info* device);
typedef struct lantern_pairing_sink lantern_pairing_sink;
LANTERN_API lantern_status lantern_pairing_sink_add(
    lantern_pairing_sink* sink, const lantern_pairing_info* pairing);
typedef struct lantern_invitation_sink lantern_invitation_sink;
LANTERN_API lantern_status lantern_invitation_sink_add(
    lantern_invitation_sink* sink, const lantern_invitation_info* invitation);
typedef struct lantern_pairing_poll_sink lantern_pairing_poll_sink;
LANTERN_API lantern_status lantern_pairing_poll_sink_set(
    lantern_pairing_poll_sink* sink, const lantern_pairing_poll_info* poll);

typedef struct lantern_account_callbacks
{
    size_t struct_size;
    void* user;
    /* The accounts, the devices and the pairings: required. A callback that
     * finds nothing returns LANTERN_OK and adds nothing. */
    /* The account of that name. */
    lantern_status (*account)(void* user, lantern_str name, lantern_account_sink* sink, lantern_error* error);
    /* The device whose token has this SHA-256, unless it is unknown, revoked
     * or expired at `now` (Unix seconds). */
    lantern_status (*device_of)(void* user, const uint8_t token_sha256[32], int64_t now,
        lantern_device_sink* sink, lantern_error* error);
    /* Keeps a device and the SHA-256 of its token. */
    lantern_status (*add_device)(
        void* user, const lantern_device_info* device, const uint8_t token_sha256[32], lantern_error* error);
    /* The live devices of an account, oldest first. */
    lantern_status (*devices)(
        void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error);
    /* Revokes a device's token at once (§ 5.1); `*found` is false when there is none. */
    lantern_status (*revoke_device)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Keeps a pairing that waits; the store also forgets those past `expires`. */
    lantern_status (*add_pairing)(void* user, const lantern_pairing_info* pairing, int64_t now,
        lantern_pairing_added* result, lantern_error* error);
    /* The pairing at this poll address (a secret: compare it in constant time). */
    lantern_status (*pairing)(
        void* user, lantern_str poll, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* The pairing waiting with this code, as the user typed it (case, spaces and
     * dashes ignored). */
    lantern_status (*pairing_by_code)(
        void* user, lantern_str code, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* Marks the pairing at `poll` approved: the account, the scopes granted and
     * the token to give once. `*done` is false when it is no longer waiting. */
    lantern_status (*approve_pairing)(void* user, lantern_str poll, lantern_str account,
        const char* const* granted, size_t granted_count, lantern_str token, bool has_token_lifetime,
        int64_t token_lifetime, int64_t now, bool* done, lantern_error* error);
    /* Marks the pairing at `poll` refused. `*done` is false when it is no longer waiting. */
    lantern_status (*refuse_pairing)(
        void* user, lantern_str poll, int64_t now, bool* done, lantern_error* error);
    /* A poll (§ 5.2): counts `interval` from the last poll it answered, never
     * from one it refused (L-5.2-15), and gives the token once. */
    lantern_status (*poll_pairing)(
        void* user, lantern_str poll, int64_t now, lantern_pairing_poll_sink* sink, lantern_error* error);
    /* Forgets the pairings approved for an account that was deleted, before they were collected. */
    lantern_status (*forget_user)(void* user, lantern_str account, lantern_error* error);

    /* The administration API (§ 5.7) and the invitations (§ 5.5): all of the
     * following or none (NULL `accounts`: the store administers nothing, the
     * server offers neither and calls none of them). */
    /* Every account, by name. */
    lantern_status (*accounts)(void* user, lantern_account_sink* sink, lantern_error* error);
    /* Keeps a new account; `*created` is false when the name is taken. */
    lantern_status (*create_account)(
        void* user, const lantern_account_info* account, bool* created, lantern_error* error);
    /* Changes an account's state (`has_frozen`) and its scopes (`scopes`, not NULL: the
     * devices' are cut back at every request); `*found` is false when there is no such account. */
    lantern_status (*change_account)(void* user, lantern_str name, bool has_frozen, bool frozen,
        const char* const* scopes, size_t scope_count, bool* found, lantern_error* error);
    /* Forgets an account at once and whole: its devices, its invitations and the pairings
     * approved for it. `*found` is false when there is none. */
    lantern_status (*delete_account)(void* user, lantern_str name, bool* found, lantern_error* error);
    /* The live devices, oldest first; of one account, or of all when `account` is empty. */
    lantern_status (*all_devices)(
        void* user, lantern_str account, int64_t now, lantern_device_sink* sink, lantern_error* error);
    /* The pairings still waiting for a decision, oldest first. */
    lantern_status (*waiting_pairings)(
        void* user, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* The pairing waiting under that administrator's id ("pr_…"). */
    lantern_status (*pairing_by_id)(
        void* user, lantern_str id, int64_t now, lantern_pairing_sink* sink, lantern_error* error);
    /* Keeps an invitation. */
    lantern_status (*add_invitation)(
        void* user, const lantern_invitation_info* invitation, lantern_error* error);
    /* The invitations that can still be redeemed at `now`, oldest first. */
    lantern_status (*invitations)(
        void* user, int64_t now, lantern_invitation_sink* sink, lantern_error* error);
    /* Revokes an invitation; `*found` is false when there is none. */
    lantern_status (*revoke_invitation)(void* user, lantern_str id, bool* found, lantern_error* error);
    /* Counts one more device on the invitation of that code (as a user typed it) and adds it as it
     * is then; nothing when it is unknown, expired, revoked or used up. Atomic: devices redeeming at
     * once never get past `devices` (L-5.5-2). */
    lantern_status (*redeem_invitation)(
        void* user, lantern_str code, int64_t now, lantern_invitation_sink* sink, lantern_error* error);
    void (*release)(void* user);
} lantern_account_callbacks;
typedef struct lantern_account_store lantern_account_store;
LANTERN_API lantern_status lantern_account_store_create(const lantern_account_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error);
/* The accounts, the devices, the pairings and the invitations in memory, behind a mutex, and
 * administering: the app sets the accounts up with the two functions below, and the server adds the
 * devices and the pairings. They are lost with the store. */
LANTERN_API lantern_status lantern_account_store_create_memory(
    const lantern_allocator* allocator, lantern_account_store** out, lantern_error* error);
LANTERN_API void lantern_account_store_free(lantern_account_store* store);
/* A new account of a memory store (USAGE for a name that is not § 5.7's, a scope that is not
 * § 4.2's, a name already taken, or a store of callbacks). `created`: Unix seconds. */
LANTERN_API lantern_status lantern_account_store_add_account(
    lantern_account_store* store, const lantern_account_info* account, lantern_error* error);
/* A token this store did not issue (a demo's, one moved from another store) to an account of a
 * memory store, kept as its hash; `key` (32 bytes) binds it to a device key (§ 5.4), NULL: not
 * bound. `expires`: NULL for a token until it is revoked. The device's id comes from the hash. */
LANTERN_API lantern_status lantern_account_store_add_token(lantern_account_store* store, lantern_str token,
    lantern_str account, lantern_str device_name, const char* const* scopes, size_t scope_count,
    const uint8_t* key, int64_t created, const int64_t* expires, lantern_error* error);

/* ------------------------------------------- Requests for games (§ 11) */

/* A request for a game, as kept (§ 11): the account that made it beside what
 * clients read. `status` is "open", "done" or "declined" (the last two are
 * final); `name` is the title's name when the library knew it, `reason` the
 * administrator's words on a declined one (both may be ""). */
typedef struct lantern_request_info
{
    size_t struct_size;
    const char* id; /* "r_" and letters, digits, '_' and '-' */
    const char* user; /* the account's name */
    const char* platform;
    const char* title_id;
    const char* name;
    const char* status;
    int64_t created; /* Unix seconds */
    int64_t updated; /* when the status last changed */
    const char* reason;
} lantern_request_info;

/* What the request store's callbacks put into: each request is copied at
 * once. A call that expects one answer takes one add. */
typedef struct lantern_request_sink lantern_request_sink;
/* LANTERN_ERROR_USAGE for a request without its id, its account, its
 * platform, its title id or its status, or a second one where one is
 * expected. */
LANTERN_API lantern_status lantern_request_sink_add(
    lantern_request_sink* sink, const lantern_request_info* request);

/* Where a server keeps the requests for games, for the accounts with the
 * scope `requests` (§ 11): the library's own, in memory
 * (lantern_request_store_create_memory()), or the app's callbacks over its
 * database. The server does the protocol's work (the platform and the title
 * id, a request per open title, withdrawing, the states of the table, the
 * limit of open requests per account); a store keeps the documents, per
 * account. Every call is atomic, and several threads make them. A callback
 * that fails (a status other than LANTERN_OK) makes the request a 500. Every
 * string a callback is given is borrowed for the call. */
typedef struct lantern_request_callbacks
{
    size_t struct_size;
    void* user;
    /* An account's requests, or everyone's when `account` is empty, in the
     * order they were made. */
    lantern_status (*requests)(
        void* user, lantern_str account, lantern_request_sink* sink, lantern_error* error);
    /* The request of that id, whoever made it; a request that is not there:
     * LANTERN_OK and nothing added. */
    lantern_status (*request)(void* user, lantern_str id, lantern_request_sink* sink, lantern_error* error);
    /* Keeps a new request. */
    lantern_status (*add)(void* user, const lantern_request_info* request, lantern_error* error);
    /* Sets the status, the reason and the time of the request of that id;
     * `*found` is false when there is none. */
    lantern_status (*set_status)(void* user, lantern_str id, lantern_str status, lantern_str reason,
        int64_t updated, bool* found, lantern_error* error);
    /* Removes the account's own request, and puts it in the sink as it was;
     * nothing when the account has none of that id. */
    lantern_status (*remove)(
        void* user, lantern_str account, lantern_str id, lantern_request_sink* sink, lantern_error* error);
    /* Erases an account's requests (§ 5.7). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_request_callbacks;
typedef struct lantern_request_store lantern_request_store;
LANTERN_API lantern_status lantern_request_store_create(const lantern_request_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error);
/* The requests in memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_request_store_create_memory(
    const lantern_allocator* allocator, lantern_request_store** out, lantern_error* error);
LANTERN_API void lantern_request_store_free(lantern_request_store* store);

/* ------------------------------------------------ Save backups (§ 9) */

/* A backup as a store keeps it (§ 9.1): the fields of the document the server
 * lists, `sha256` and `size` those of the archive as kept (an encrypted one
 * is kept as sent, § 9.4, and never decrypted). `slot`, `kind`, `profile`,
 * `note`, `device` and `created` are "" (or NULL) when absent;
 * `encryption_scheme` is "" (or NULL) for a backup that is not encrypted. */
typedef struct lantern_stored_save
{
    size_t struct_size;
    const char* platform;
    const char* title_id;
    const char* save_id;
    const char* created; /* RFC 3339 */
    uint64_t size;
    uint8_t sha256[32];
    const char* slot;
    const char* kind;
    bool has_game_version_code;
    uint64_t game_version_code;
    const char* profile;
    const char* note;
    const char* device;
    const char* encryption_scheme;
    const char* encryption_key_id;
} lantern_stored_save;

/* An upload under way (§ 9.3): the backup it will make (`save`: its platform,
 * title and fields, the `size` and `sha256` announced; `save_id` and `created`
 * are "" until it ends), the account that opened it, when it is gone (Unix
 * seconds) and how many bytes the store holds (`offset`). */
typedef struct lantern_stored_upload
{
    size_t struct_size;
    const char* id; /* "u_" and letters, digits, '_' and '-' */
    const char* user; /* the account's name */
    const lantern_stored_save* save;
    int64_t expires;
    uint64_t offset;
} lantern_stored_upload;

/* What the bytes of an upload hold now: their SHA-256 and their first 16
 * (`head_size` fewer for a shorter upload). */
typedef struct lantern_upload_state
{
    size_t struct_size;
    uint8_t sha256[32];
    uint8_t head[16];
    size_t head_size;
} lantern_upload_state;

/* What the save store's callbacks put into: each backup, or upload, is
 * copied at once. A call that expects one answer takes one add. */
typedef struct lantern_save_sink lantern_save_sink;
typedef struct lantern_upload_sink lantern_upload_sink;
/* LANTERN_ERROR_USAGE for a backup without its platform, its title id, its
 * id or its `created`, or a second one where one is expected. */
LANTERN_API lantern_status lantern_save_sink_add(lantern_save_sink* sink, const lantern_stored_save* save);
/* LANTERN_ERROR_USAGE for an upload without its id, its account or its
 * platform and title id, or a second one where one is expected. */
LANTERN_API lantern_status lantern_upload_sink_add(
    lantern_upload_sink* sink, const lantern_stored_upload* upload);

/* Where a server keeps the save backups and the resumable uploads under way,
 * for the accounts with the scope `saves` (§ 9): the library's own, in memory
 * (lantern_save_store_create_memory()), or the app's callbacks over its disk
 * or database. The server does the protocol's work (the platform and the
 * fields, the Content-Digest of a request and the SHA-256 of the whole
 * archive, the limits, the backups kept per title, the encrypted backups kept
 * as sent); a store keeps bytes and documents, per account, and never sees a
 * whole archive at once: a body reaches it piece by piece (`append`), so a
 * large save is never held in memory by the server. A save sent in one
 * request goes through the same calls as an upload. Every call is atomic, and
 * several threads make them (the server never writes one upload from two at
 * once). A callback that fails (a status other than LANTERN_OK) makes the
 * request a 500. Every string a callback is given is borrowed for the call. */
typedef struct lantern_save_callbacks
{
    size_t struct_size;
    void* user;
    /* The account's backups, the oldest kept first. */
    lantern_status (*saves)(void* user, lantern_str account, lantern_save_sink* sink, lantern_error* error);
    /* A backup's bytes, as kept: put with lantern_file_sink_set(), `size` and
     * `sha256` those of the save, "application/octet-stream" for an encrypted
     * one and "application/zip" otherwise. Nothing put: the account has none
     * of that id. */
    lantern_status (*archive)(
        void* user, lantern_str account, lantern_str save_id, lantern_file_sink* sink, lantern_error* error);
    /* Removes a backup; `*found` is false when the account has none of that id. */
    lantern_status (*drop)(
        void* user, lantern_str account, lantern_str save_id, bool* found, lantern_error* error);
    /* Starts an upload with no byte yet (`offset` is ignored). */
    lantern_status (*open_upload)(void* user, const lantern_stored_upload* upload, lantern_error* error);
    /* The upload of that id, with the bytes held now as its `offset`; nothing
     * added: there is none. */
    lantern_status (*upload)(void* user, lantern_str id, lantern_upload_sink* sink, lantern_error* error);
    /* Every upload under way, whoever opened it. */
    lantern_status (*uploads)(void* user, lantern_upload_sink* sink, lantern_error* error);
    /* Adds bytes at the end of the upload; `*offset` is its new size. */
    lantern_status (*append)(void* user, lantern_str id, const uint8_t* bytes, size_t size, uint64_t* offset,
        lantern_error* error);
    /* Cuts the upload back to `size` bytes (a chunk that did not check out). */
    lantern_status (*truncate)(void* user, lantern_str id, uint64_t size, lantern_error* error);
    /* The SHA-256 and the first bytes of what the upload holds. */
    lantern_status (*upload_state)(
        void* user, lantern_str id, lantern_upload_state* out, lantern_error* error);
    /* The upload's bytes become the backup `save` (of the upload's account);
     * the upload is gone. */
    lantern_status (*keep_upload)(
        void* user, lantern_str id, const lantern_stored_save* save, lantern_error* error);
    /* Drops an upload and its bytes. */
    lantern_status (*abandon)(void* user, lantern_str id, lantern_error* error);
    /* Erases an account's backups and uploads (§ 5.7). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_save_callbacks;
typedef struct lantern_save_store lantern_save_store;
LANTERN_API lantern_status lantern_save_store_create(const lantern_save_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error);
/* The backups and uploads in memory, behind a mutex: lost with the store. */
LANTERN_API lantern_status lantern_save_store_create_memory(
    const lantern_allocator* allocator, lantern_save_store** out, lantern_error* error);
LANTERN_API void lantern_save_store_free(lantern_save_store* store);

/* What an account keeps of its sync data (§ 20), as the sync store's callbacks
 * give or are given it: an item with its key, its JSON `value` ("" for a
 * deletion, which has `deleted` instead), its `updated` (a sync time as kept)
 * and the `rev` of the collection at which it was last written. Borrowed for
 * the call. */
typedef struct lantern_stored_sync_item
{
    size_t struct_size;
    const char* key;
    const char* value;
    bool deleted;
    const char* updated;
    uint64_t rev;
} lantern_stored_sync_item;

/* What the sync store's callbacks put into: the generation, the collections
 * of an overview, a collection's revision, floor and items. Each is copied at
 * once. LANTERN_ERROR_USAGE for a call the callback's question does not take
 * (an item for an overview), a generation or collection that is empty, or an
 * item without its key or its `updated`. */
typedef struct lantern_sync_sink lantern_sync_sink;
/* The account's generation (§ 20.5): what `overview`, `read` and `erase` answer. */
LANTERN_API lantern_status lantern_sync_sink_set_generation(lantern_sync_sink* sink, lantern_str generation);
/* `overview`: a collection the account holds items in, with its revision and
 * its live items; the others are empty, at revision 0. */
LANTERN_API lantern_status lantern_sync_sink_add_collection(
    lantern_sync_sink* sink, lantern_str name, uint64_t rev, uint64_t items);
/* `read`: the collection's revision and its floor, the revision up to which
 * deletions were dropped (0: none; a read after an older revision is a 410). */
LANTERN_API lantern_status lantern_sync_sink_set_rev(lantern_sync_sink* sink, uint64_t rev, uint64_t floor);
/* `read`: an item, deletions included, in any order. */
LANTERN_API lantern_status lantern_sync_sink_add_item(
    lantern_sync_sink* sink, const lantern_stored_sync_item* item);

/* Where a server keeps the sync data (§ 20), for the accounts with the scopes
 * `sync.read` and `sync.write`: the library's own, in memory
 * (lantern_sync_store_create_memory()), or the app's callbacks over its disk
 * or database. The server does the protocol's work (the collections and the
 * form of their items, § 20.4's merge item by item, the revisions, If-Match,
 * the generation, the limit of items, the events); a store keeps each
 * account's collections of items, deletions included, a revision per
 * collection and a generation that changes only when the data is erased.
 * A deletion is kept at least 30 days (L-20.5-2); a store that drops the
 * older ones tells up to which revision (`floor`). Every call is atomic and
 * several threads make them. A callback that fails (a status other than
 * LANTERN_OK) makes the request a 500. Every string a callback is given is
 * borrowed for the call. `account` is the account's name, `now` Unix seconds. */
typedef struct lantern_sync_callbacks
{
    size_t struct_size;
    void* user;
    /* How many items a collection holds at most (`limits.sync_items`,
     * L-20.5-4), 1 to 100000 (0: 10000). */
    uint32_t item_limit;
    /* The account's generation (a new one when it has none yet, which the
     * store keeps) and the collections it holds items in. */
    lantern_status (*overview)(
        void* user, lantern_str account, int64_t now, lantern_sync_sink* sink, lantern_error* error);
    /* A collection whole (empty at revision 0 when the account has none, with
     * the generation). */
    lantern_status (*read)(void* user, lantern_str account, lantern_str collection, int64_t now,
        lantern_sync_sink* sink, lantern_error* error);
    /* Keeps `items` (each item replaces the one of its key) and sets the
     * collection's revision to `rev`. */
    lantern_status (*write)(void* user, lantern_str account, lantern_str collection,
        const lantern_stored_sync_item* items, size_t count, uint64_t rev, int64_t now, lantern_error* error);
    /* Erases a collection, or every one when `collection` is empty, deletions
     * included, and gives the account a new generation (L-20.5-1), which it
     * puts with lantern_sync_sink_set_generation(). */
    lantern_status (*erase)(void* user, lantern_str account, lantern_str collection, lantern_sync_sink* sink,
        lantern_error* error);
    /* Erases an account's data, the account being deleted (L-20.5-3). */
    lantern_status (*forget)(void* user, lantern_str account, lantern_error* error);
    /* Called once, when the store is freed; may be NULL. */
    void (*release)(void* user);
} lantern_sync_callbacks;
typedef struct lantern_sync_store lantern_sync_store;
LANTERN_API lantern_status lantern_sync_store_create(const lantern_sync_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error);
/* The sync data in memory, behind a mutex: lost with the store. `random`
 * draws the generations and outlives the store; `item_limit` is 1 to 100000
 * (0: 10000). */
LANTERN_API lantern_status lantern_sync_store_create_memory(lantern_random* random, uint32_t item_limit,
    const lantern_allocator* allocator, lantern_sync_store** out, lantern_error* error);
LANTERN_API void lantern_sync_store_free(lantern_sync_store* store);

/* What a server is: zero (or NULL) members keep the defaults. */
typedef struct lantern_server_options
{
    size_t struct_size;
    /* The server's UUID, which never changes: lower case, version 4 or 7 (§ 4.2). */
    const char* uid;
    /* What clients show: 1 to 512 bytes. */
    const char* name;
    /* The routes' prefix: a path. "/api/lantern". */
    const char* base;
    /* The scheme a request came by when its own says none: "https" (the
     * default) or "http". */
    const char* scheme;
    /* The origins whose pages may read this server (§ 2.5): "https://app.example.org",
     * or "*" for every one; none by default. */
    const char* const* cors_origins;
    size_t cors_origin_count;
    /* Strict-Transport-Security (§ 2) goes on every answer that came over
     * HTTPS; `hsts` sends it too when TLS ends before the server (a proxy).
     * `hsts_max_age` in seconds, 15552000 (six months) or more; 0: a year. */
    bool hsts;
    uint32_t hsts_max_age;
    /* JSON answers of `compression_min` bytes or more (0: 256) go out coded
     * to a client whose Accept-Encoding allows it (§ 2.1): br, zstd or gzip,
     * the one the client weighs highest (a tie: br, then zstd, then gzip).
     * br and zstd are there when the library was built with libbrotli and
     * libzstd, gzip always; the ETag carries the coding (`"…-gzip"`), and
     * a body that does not shrink goes out plain. `no_compression`
     * turns all of it off. */
    bool no_compression;
    uint32_t compression_min;
    /* The largest page, 1 to 1000 (0: 500), and the default one (0: 100). */
    uint32_t page_limit;
    uint32_t default_page_size;
    /* How long a cursor lives, in seconds (0: an hour); then 410. */
    uint32_t cursor_lifetime;
    /* The handshake's `software` and `motd` (whose language is English). */
    const char* software_name;
    const char* software_version;
    const char* motd;
    /* Since API 10. Tokens, pairing and signatures (§ 5): the store of the
     * accounts, the devices and the pairings. NULL: the server is anonymous,
     * takes no token and offers neither `pairing` nor `signatures`. Borrowed:
     * it outlives the server. */
    lantern_account_store* accounts;
    /* A server that is private answers a call without a token with 401 on the
     * routes that need one; the handshake and pairing stay open (§ 4.2).
     * Public: an anonymous caller reads the library. Needs `accounts`. */
    bool require_auth;
    /* Issue and take only tokens bound to a device key (§ 5.4): a pairing
     * without a key is a 400 `key_required`, a token without one a 401
     * `signature_required`. Needs `accounts`. */
    bool bound_only;
    /* The administration API (§ 5.7) and the invitations (§ 5.5) are offered
     * when the store administers; `no_admin` leaves them out. */
    bool no_admin;
    /* How many seconds a signature's `created` may differ from the clock
     * (`auth.skew`), 60 to 900 (0: 60). A nonce is kept twice as long. */
    uint32_t skew;
    /* The most nonces kept at once, then a signed request is a 429 until the
     * oldest expire (0: 65536). */
    uint32_t nonce_limit;
    /* The approval page (§ 5.2, § 5.3): a path of this server, which shows the
     * code and the short fingerprint of `spki` and approves nothing, or an
     * absolute URL of the app's own page. NULL: "/pair". */
    const char* verify;
    /* The SHA-256 of the server's TLS key, its DER SubjectPublicKeyInfo
     * (§ 5.3): the approval page shows its short form. NULL: none (plain HTTP
     * on loopback, or a CA vouches for it); else 32 bytes. */
    const uint8_t* spki;
    /* Seconds a new token lives (0: until it is revoked). */
    uint32_t token_lifetime;
    /* A pairing's code: seconds between two polls (1 to 60; 0: 5), seconds it
     * lives (1 to 600; 0: 600). */
    uint32_t pairing_interval;
    uint32_t pairing_expires;
    /* Pairing requests per address in a window of seconds, then 429
     * (L-5.2-8; 0: 30 in 60), and wrong invitation codes per address in a
     * window, then 429 (0: 10 in 600). */
    uint32_t pairing_requests;
    uint32_t pairing_window;
    uint32_t invitation_attempts;
    uint32_t invitation_window;
    /* Since API 15. Requests for games (§ 11), for the accounts with the scope
     * `requests`: where they are kept. NULL: the server offers no `requests`;
     * it also needs `accounts`. With them, an administrator reads and decides
     * every account's requests (§ 5.7), and deleting an account erases its
     * own. Borrowed: it outlives the server. */
    lantern_request_store* requests;
    /* Mark `done` by itself the open requests whose title has an app in the
     * library, at the first request after the server is made and after each
     * change of the library it learns of; `no_settle_requests`: only
     * lantern_server_settle_requests() does. */
    bool no_settle_requests;
    /* Since API 16. Save backups (§ 9), for the accounts with the scope
     * `saves`: where they are kept. NULL: the server offers no `saves`; it
     * also needs `accounts`. Borrowed: it outlives the server. */
    lantern_save_store* saves;
    /* The limits of the saves (handshake `limits`); 0 keeps the default: the
     * largest save sent in one request (8 MiB), the largest save at all
     * (1 GiB), an upload's chunk size (1 MiB), the backups kept per title,
     * platform and account (10, the oldest beyond are dropped) and the hours
     * an upload may take before it is gone (24). */
    uint64_t save_body;
    uint64_t save_size;
    uint64_t save_chunk;
    uint32_t saves_kept;
    uint32_t upload_hours;
    /* Keep no backup encrypted on the device (§ 9.4, `encrypted_saves`): a
     * backup sent with an `encryption` is a 400 (L-9.4-5). */
    bool no_encrypted_saves;
    /* Since API 17. Differential updates (§ 22): the route
     * <base>/v1/chunks/sha256/<hex>, for the scope `library`, and
     * `features.deltas` in the handshake. The library gives its files their
     * `chunks` and its `chunk_index` callback their indexes; without the
     * option, a file that carries `chunks` names an index that is a 404. */
    bool deltas;
    /* Peers (§ 19.3): the seed of the server's grant key, 32 bytes of an
     * Ed25519 key (NULL: no `peers`). Keep it, for grants alone: peers learn
     * the public key from the handshake. `grant_lifetime`: the seconds a
     * grant lives, 1 to 900 (0: 600). */
    const uint8_t* grant_seed;
    uint32_t grant_lifetime;
    /* Since API 18. Events (§ 18): the stream at <base>/v1/events and the long
     * poll of `changes?since=&wait=`, for a caller with a scope that reads one
     * kind of them; the handshake's `features.events` and `limits`. The app's
     * HTTP server steps the streams and holds the long polls (see
     * lantern_server_response_hold() and lantern_server_response_step()).
     * Streams and held requests use the library and the account store while
     * they last: drop them before either. The journal is kept in memory (an
     * event id of a previous run is a 410). */
    bool events;
    /* The most seconds between two lines of a stream, 5 to 60 (0: 15). */
    uint32_t heartbeat;
    /* The streams a token may hold at once (an anonymous caller: an address),
     * 1 or more (0: 2). */
    uint32_t event_streams;
    /* The longest wait of a long poll, in seconds, 30 to 300 (0: 60). */
    uint32_t wait_limit;
    /* The events kept for resuming, 1 to 1000000 (0: 10000); an id older than
     * the last of them is a 410. */
    uint32_t events_kept;
    /* How long a stream lives before the server ends it (the client resumes
     * with the last id it read), in seconds, 60 or more (0: 3600). */
    uint32_t stream_lifetime;
    /* Since API 19. Sync (§ 20), for the accounts with the scopes `sync.read`
     * and `sync.write`: where it is kept. NULL: the server offers no `sync`;
     * it also needs `accounts`. Deleting an account erases its sync data, and
     * a change tells the account's devices with the event `sync` when
     * `events` is on. Borrowed: it outlives the server. */
    lantern_sync_store* sync;
} lantern_server_options;

typedef struct lantern_server lantern_server;
/* `library`, `random` (which draws the cursors' secret) and `clock` are
 * borrowed: they outlive the server. A library serves one server. */
LANTERN_API lantern_status lantern_server_create(const lantern_server_options* options,
    lantern_library* library, lantern_random* random, lantern_clock* clock,
    const lantern_allocator* allocator, lantern_server** out, lantern_error* error);
LANTERN_API void lantern_server_free(lantern_server* server);
/* The routes' prefix, without a trailing "/". Borrowed. */
LANTERN_API lantern_str lantern_server_base(const lantern_server* server);
/* Since API 15. Marks `done` the open requests (§ 11) whose title has an app
 * in the library, and says how many (`*settled` may be NULL). USAGE without
 * `requests`. */
LANTERN_API lantern_status lantern_server_settle_requests(
    const lantern_server* server, size_t* settled, lantern_error* error);

/* A request, as the HTTP server parsed it: borrowed for the call. */
typedef struct lantern_server_request
{
    size_t struct_size;
    lantern_str method; /* upper case: "GET" */
    /* The request target as sent, the path and the query, percent-encoded
     * ("/api/lantern/v1/apps?platform=switch"): the server decodes it, and
     * answers 400 for one that is not a path or has a bad escape. */
    lantern_str target;
    const lantern_header* headers;
    size_t header_count;
    const uint8_t* body; /* only the routes that take one read it */
    size_t body_size;
    lantern_str scheme; /* "https" or "http", the one the request came by; empty: the options' */
    lantern_str remote; /* the caller's address, as text */
    /* Since API 18. A request the server held (lantern_server_response_hold())
     * and that is handed to it again, unchanged: `resumed` is true and
     * `waited_ms` the milliseconds it was held so far. Never set for a new
     * request. */
    bool resumed;
    uint64_t waited_ms;
} lantern_server_request;

typedef struct lantern_server_response lantern_server_response;
/* The answer to `request`, never an error but for a misuse (USAGE): a
 * failure of the library is a 500 `internal` (§ 12). Safe to call from
 * several threads when the library's callbacks are. */
LANTERN_API lantern_status lantern_server_handle(const lantern_server* server,
    const lantern_server_request* request, lantern_server_response** out, lantern_error* error);
LANTERN_API void lantern_server_response_free(lantern_server_response* response);
LANTERN_API uint16_t lantern_server_response_status(const lantern_server_response* response);
/* The headers, in the order they were set. `Content-Length` is always among
 * them (HEAD's and 304's included, whose body is empty); `Date` and the
 * connection's own headers are the HTTP server's. Borrowed. */
LANTERN_API size_t lantern_server_response_header_count(const lantern_server_response* response);
LANTERN_API lantern_header lantern_server_response_header(
    const lantern_server_response* response, size_t index);
/* The body held in memory (a JSON document, an error); empty for a file's
 * answer. Borrowed. */
LANTERN_API lantern_str lantern_server_response_body(const lantern_server_response* response);
/* A file's answer (a package, whole or a range): the bytes to send after the
 * head, `*length` of them. False when the answer has no file. */
LANTERN_API bool lantern_server_response_file(const lantern_server_response* response, uint64_t* length);
/* The file's bytes from `position` (0 to length - 1) on: calls the library's
 * reader, `*read` the bytes put in `out` (up to `size` and to the file's end;
 * 0 at its end). A reader's failure is its status (STORAGE by default). */
LANTERN_API lantern_status lantern_server_response_read_file(lantern_server_response* response,
    uint64_t position, uint8_t* out, size_t size, size_t* read, lantern_error* error);
/* Since API 18. Events (§ 18), for a server made with the option `events`.
 * The server stops on purpose (L-18.2-2): every stream gives `shutdown` and
 * ends, and the held long polls answer at once; later streams begin with
 * `shutdown`. Call it before closing the connections. */
LANTERN_API void lantern_server_shutdown(const lantern_server* server);
/* The library changed, for a library whose app does not give its callback
 * `observe`: the event `library` goes to the callers who may see a change.
 * Nothing without `events`. Same rules as lantern_library_observer_changed(). */
LANTERN_API void lantern_server_library_changed(
    const lantern_server* server, const lantern_library_change* changes, size_t count);
/* A number that changes whenever an event is recorded or the server shuts
 * down: a held request waits until it is not the response's mark any more. */
LANTERN_API uint64_t lantern_server_event_mark(const lantern_server* server);
/* A long poll with nothing to say yet is not an answer (§ 18.3): hold the
 * request until lantern_server_event_mark() is not `*mark` any more, or `*ms`
 * milliseconds have passed (the server closing ends it too), then hand the same
 * request to lantern_server_handle() again with `resumed` and `waited_ms` set;
 * the new response may hold again. False: an answer. */
LANTERN_API bool lantern_server_response_hold(
    const lantern_server_response* response, uint32_t* ms, uint64_t* mark);
/* A stream (§ 18.1) is an answer of status 200 with no `Content-Length` and no
 * body: after the head, step it as often as the HTTP server's clock lets it
 * (every few tens of milliseconds gives events in good time, and at the least
 * once within the heartbeat) and write what it says, until it gives false or
 * the client leaves, then close the connection. */
LANTERN_API bool lantern_server_response_is_stream(const lantern_server_response* response);
/* Steps a stream at `now_ms`, milliseconds of a steady clock of the app's (any
 * origin, never going back). `*out` is what it says now (borrowed until the
 * next step or the response is freed; empty: nothing). The result is false
 * once the stream is over: `*out` then holds its last bytes. USAGE for a
 * response that is no stream. */
LANTERN_API bool lantern_server_response_step(
    lantern_server_response* response, uint64_t now_ms, lantern_str* out, lantern_error* error);
/* "OK", "Not Found"…: the reason phrase of a status. */
LANTERN_API const char* lantern_server_status_text(uint16_t status);

/* The app's side of a pairing (§ 5.2): its approval page, once the user is
 * signed in there, looks the code up as the user typed it (case, spaces and
 * dashes ignored), shows the device, the scopes it asks for and this server's
 * fingerprint, and approves or refuses. Needs an account store; USAGE
 * without one. */
typedef struct lantern_waiting_pairing lantern_waiting_pairing;
/* LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_waiting_pairing(
    const lantern_server* server, lantern_str code, lantern_waiting_pairing** out, lantern_error* error);
LANTERN_API void lantern_waiting_pairing_free(lantern_waiting_pairing* pairing);
LANTERN_API lantern_str lantern_waiting_pairing_get_code(const lantern_waiting_pairing* pairing);
/* The device's name, as it asked. */
LANTERN_API lantern_str lantern_waiting_pairing_get_device(const lantern_waiting_pairing* pairing);
/* The scopes it asks for, known ones only. */
LANTERN_API size_t lantern_waiting_pairing_get_scope_count(const lantern_waiting_pairing* pairing);
LANTERN_API lantern_str lantern_waiting_pairing_get_scope_at(
    const lantern_waiting_pairing* pairing, size_t index);
/* Whether the token will be bound to a device key (§ 5.4). */
LANTERN_API bool lantern_waiting_pairing_get_bound(const lantern_waiting_pairing* pairing);
/* Approves it for the account `account`: the scopes it asked for (those of
 * `scopes` among them, or all when `scope_count` is zero) that the account
 * holds. The token waits for the device's next poll. `granted`, when given,
 * gets the scopes granted. LANTERN_ABSENT when nothing waits under that code;
 * USAGE for an account that does not exist. */
LANTERN_API lantern_status lantern_server_approve_pairing(const lantern_server* server, lantern_str code,
    lantern_str account, const char* const* scopes, size_t scope_count, const lantern_allocator* allocator,
    lantern_strings** granted, lantern_error* error);
/* Refuses it: the device's next poll is a 410. LANTERN_ABSENT when nothing waits under that code. */
LANTERN_API lantern_status lantern_server_refuse_pairing(
    const lantern_server* server, lantern_str code, lantern_error* error);

/* ------------------------------------------ Writing a static library (§ 21) */

/* A library of callbacks (lantern_library_create()) written as a static
 * library: lantern.json and v1/, for a web host's folder, a USB key or an SD
 * card, with no server at all. The documents are those a server answers
 * (the apps sorted by name as § 2.3 compares names, then by id; pages whose
 * cursors are fixed; every package by its SHA-256 at
 * v1/blobs/sha256/<hex>, its chunk index at v1/chunks/sha256/<hex>.json), the
 * same bytes as the C++ library's export and the other languages' for the
 * same library, but for `generated`. A package is copied as it is and
 * checked again once copied (§ 6.6): one that is not the file of its
 * SHA-256 is never left in the library. An export replaces the lantern.json
 * and v1/ of an earlier one and nothing else of the folder; v1/ is written
 * whole, lantern.json last. It writes nothing over a lantern.json of a
 * newer schema (§ 3.2: UNSUPPORTED), nor beside a v1/ no earlier export
 * wrote (USAGE), and keeps the members of the lantern.json it replaces that
 * it does not know. A library of callbacks offers the apps: the other
 * families are empty pages and `features` says 0 for them (§ 21.2). Since
 * API 9. */

/* Where a static library is written: a folder, a card, memory. The export
 * calls it from one thread, one file at a time: begin(), append() as many
 * times as needed, then end(). */
typedef struct lantern_static_handshake_sink lantern_static_handshake_sink;
/* From read_handshake(): the bytes of the lantern.json that is there (copied
 * at once). Not called, there is none. */
LANTERN_API lantern_status lantern_static_handshake_sink_set(
    lantern_static_handshake_sink* sink, const uint8_t* bytes, size_t size);
typedef struct lantern_static_sink_callbacks
{
    size_t struct_size;
    void* user;
    /* The lantern.json that is there, if any. */
    lantern_status (*read_handshake)(void* user, lantern_static_handshake_sink* sink, lantern_error* error);
    /* Whether a v1/ is there. */
    lantern_status (*has_tree)(void* user, bool* present, lantern_error* error);
    /* Removes v1/ and everything in it. */
    lantern_status (*remove_tree)(void* user, lantern_error* error);
    /* Starts the file at `path`, relative to the root ("lantern.json",
     * "v1/blobs/sha256/<hex>"), its folders made when they are not there.
     * A reader must see it only once end(keep = true) was called: write it
     * under another name, then rename it (lantern.json especially). */
    lantern_status (*begin)(void* user, lantern_str path, lantern_error* error);
    lantern_status (*append)(void* user, const uint8_t* bytes, size_t size, lantern_error* error);
    /* Ends the file; `keep` false throws what was written away (a file that
     * did not check). */
    lantern_status (*end)(void* user, bool keep, lantern_error* error);
    void (*release)(void* user);
} lantern_static_sink_callbacks;
typedef struct lantern_static_sink lantern_static_sink;
LANTERN_API lantern_status lantern_static_sink_create(const lantern_static_sink_callbacks* callbacks,
    const lantern_allocator* allocator, lantern_static_sink** out, lantern_error* error);
LANTERN_API void lantern_static_sink_free(lantern_static_sink* sink);

typedef struct lantern_static_export_options
{
    size_t struct_size;
    /* The library's uid, which never changes (§ 4.2: version 4 or 7, lower
     * case), and its name. */
    const char* uid;
    const char* name;
    /* The language of its texts; NULL: "en". */
    const char* language;
    /* When it was generated, UTC ("2026-12-04T10:00:00Z"): the core has no
     * clock, the app gives the time. */
    const char* generated;
    /* The software that wrote it; the SDK's own when NULL. */
    const char* software_name;
    const char* software_version;
    /* The platforms to write; none: every one the library has something for. */
    const char* const* platforms;
    size_t platform_count;
    /* Items per page, 1 to 1000; 0: 100 (§ 21.2). */
    uint32_t page_size;
} lantern_static_export_options;

/* What was written. */
typedef struct lantern_static_export_summary lantern_static_export_summary;
LANTERN_API void lantern_static_export_summary_free(lantern_static_export_summary* summary);
/* The JSON documents, lantern.json included; the packages copied; the chunk
 * indexes. */
LANTERN_API size_t lantern_static_export_summary_documents(const lantern_static_export_summary* summary);
LANTERN_API size_t lantern_static_export_summary_files(const lantern_static_export_summary* summary);
LANTERN_API size_t lantern_static_export_summary_indexes(const lantern_static_export_summary* summary);
/* The platforms written, sorted. */
LANTERN_API size_t lantern_static_export_summary_platform_count(const lantern_static_export_summary* summary);
LANTERN_API lantern_str lantern_static_export_summary_platform_at(
    const lantern_static_export_summary* summary, size_t index);

/* Writes `library` into `sink`. Nothing is written until every document is
 * built. Errors: USAGE for options the protocol does not allow, a package
 * the library does not have (or of another size or SHA-256) or a v1/ no
 * earlier export wrote; UNSUPPORTED for a lantern.json of a newer schema;
 * INTEGRITY for a file that did not check once copied; the library's and the sink's own errors as
 * they are. `library` is read through its callbacks, once or more, from this
 * thread. */
LANTERN_API lantern_status lantern_export_static_library(lantern_library* library, lantern_static_sink* sink,
    const lantern_static_export_options* options, const lantern_allocator* allocator,
    lantern_static_export_summary** out, lantern_error* error);

#ifdef __cplusplus
}
#endif

#endif /* LANTERN_LANTERN_H */
