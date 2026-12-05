/*
 * The JNI side of the Kotlin sketch (../kotlin/dev/boreale/lantern/Lantern.kt):
 * each native method is one or two calls of the C API. The app's Transport
 * (a Kotlin object) becomes a lantern_transport whose send() calls it back
 * on the same thread.
 */
#include <jni.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <lantern/lantern.h>

/* The native methods of dev.boreale.lantern.Native, as javac -h would declare them */
JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_version(JNIEnv* env, jobject self);
JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_shortForm(
    JNIEnv* env, jobject self, jbyteArray sha256);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientCreate(
    JNIEnv* env, jobject self, jstring origin, jstring user_agent, jstring platform, jobject transport);
JNIEXPORT jobjectArray JNICALL Java_dev_boreale_lantern_Native_clientHandshake(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jobjectArray JNICALL Java_dev_boreale_lantern_Native_clientApps(JNIEnv* env, jobject self,
    jlong handle, jstring platform, jstring type, jstring title_id, jstring q, jstring sort, jint page_size,
    jstring cursor);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientFree(JNIEnv* env, jobject self, jlong handle);
JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_serverCreate(JNIEnv* env, jobject self, jstring uid,
    jstring name, jstring base, jstring scheme, jobjectArray fields, jlongArray version_codes,
    jobjectArray files);
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_serverHandle(JNIEnv* env, jobject self,
    jlong handle, jstring method, jstring target, jobjectArray headers, jbyteArray body, jstring scheme,
    jstring remote);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverShutdown(
    JNIEnv* env, jobject self, jlong handle);
JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverFree(JNIEnv* env, jobject self, jlong handle);

/* A client and what it holds. */
typedef struct native_client
{
    JavaVM* vm;
    jobject transport; /* a global reference */
    lantern_transport* lantern_transport;
    lantern_random* random;
    lantern_client* client;
} native_client;

static void throw_error(JNIEnv* env, const lantern_error* error)
{
    jclass type = (*env)->FindClass(env, "dev/boreale/lantern/LanternException");
    if (type == NULL)
        return;
    jmethodID make = (*env)->GetMethodID(env, type, "<init>", "(IILjava/lang/String;Ljava/lang/String;)V");
    jstring code   = (*env)->NewStringUTF(env, error->code_text);
    jstring detail = (*env)->NewStringUTF(
        env, error->detail[0] != '\0' ? error->detail : lantern_status_name(error->status));
    jobject thrown
        = (*env)->NewObject(env, type, make, (jint)error->status, (jint)error->http_status, code, detail);
    if (thrown != NULL)
        (*env)->Throw(env, (jthrowable)thrown);
}

static jstring new_string(JNIEnv* env, lantern_str text)
{
    /* NewStringUTF takes modified UTF-8: fine for the protocol's texts, which hold no NUL */
    return (*env)->NewStringUTF(env, text.data);
}

/* lantern_transport_callbacks.send: the Kotlin Transport, called back. */
static lantern_status transport_send(
    void* user, const lantern_request* request, lantern_response* response, lantern_error* error)
{
    native_client* native = user;
    JNIEnv* env           = NULL;
    if ((*native->vm)->GetEnv(native->vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK)
    {
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "not on a thread the JVM knows");
        return LANTERN_ERROR_TRANSPORT;
    }
    jclass string_type   = (*env)->FindClass(env, "java/lang/String");
    jobjectArray headers = (*env)->NewObjectArray(env, (jsize)(request->header_count * 2), string_type, NULL);
    for (size_t i = 0; i < request->header_count; ++i)
    {
        (*env)->SetObjectArrayElement(
            env, headers, (jsize)(2 * i), new_string(env, request->headers[i].name));
        (*env)->SetObjectArrayElement(
            env, headers, (jsize)(2 * i + 1), new_string(env, request->headers[i].value));
    }
    jbyteArray body = (*env)->NewByteArray(env, (jsize)request->body_size);
    if (request->body_size > 0)
        (*env)->SetByteArrayRegion(env, body, 0, (jsize)request->body_size, (const jbyte*)request->body);
    jclass transport_type = (*env)->GetObjectClass(env, native->transport);
    jmethodID method      = (*env)->GetMethodID(env, transport_type, "send",
             "(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;[B)Ldev/boreale/lantern/HttpResponse;");
    jobject answer        = (*env)->CallObjectMethod(env, native->transport, method,
               new_string(env, request->method_name), new_string(env, request->url), headers, body);
    if ((*env)->ExceptionCheck(env) || answer == NULL)
    {
        (*env)->ExceptionClear(env);
        lantern_error_set(error, LANTERN_ERROR_TRANSPORT, "the app's transport threw");
        return LANTERN_ERROR_TRANSPORT;
    }
    jclass answer_type = (*env)->GetObjectClass(env, answer);
    const jint status
        = (*env)->CallIntMethod(env, answer, (*env)->GetMethodID(env, answer_type, "getStatus", "()I"));
    jobjectArray lines = (jobjectArray)(*env)->CallObjectMethod(
        env, answer, (*env)->GetMethodID(env, answer_type, "getHeaders", "()[Ljava/lang/String;"));
    jbyteArray bytes = (jbyteArray)(*env)->CallObjectMethod(
        env, answer, (*env)->GetMethodID(env, answer_type, "getBody", "()[B"));
    if (!lantern_response_status(response, (uint16_t)status))
        return LANTERN_OK;
    const jsize count = lines == NULL ? 0 : (*env)->GetArrayLength(env, lines);
    for (jsize i = 0; i + 1 < count; i += 2)
    {
        jstring name     = (jstring)(*env)->GetObjectArrayElement(env, lines, i);
        jstring value    = (jstring)(*env)->GetObjectArrayElement(env, lines, i + 1);
        const char* n    = (*env)->GetStringUTFChars(env, name, NULL);
        const char* v    = (*env)->GetStringUTFChars(env, value, NULL);
        const bool go_on = lantern_response_header(response, n, strlen(n), v, strlen(v));
        (*env)->ReleaseStringUTFChars(env, name, n);
        (*env)->ReleaseStringUTFChars(env, value, v);
        if (!go_on)
            return LANTERN_OK;
    }
    if (bytes != NULL)
    {
        jbyte* data      = (*env)->GetByteArrayElements(env, bytes, NULL);
        const jsize size = (*env)->GetArrayLength(env, bytes);
        lantern_response_body(response, (const uint8_t*)data, (size_t)size);
        (*env)->ReleaseByteArrayElements(env, bytes, data, JNI_ABORT);
    }
    return LANTERN_OK;
}

static void free_native(JNIEnv* env, native_client* native)
{
    lantern_client_free(native->client);
    lantern_transport_free(native->lantern_transport);
    lantern_random_free(native->random);
    if (native->transport != NULL)
        (*env)->DeleteGlobalRef(env, native->transport);
    free(native);
}

JNIEXPORT jint JNICALL Java_dev_boreale_lantern_Native_version(JNIEnv* env, jobject self)
{
    (void)env;
    (void)self;
    return (jint)lantern_version();
}

JNIEXPORT jstring JNICALL Java_dev_boreale_lantern_Native_shortForm(
    JNIEnv* env, jobject self, jbyteArray sha256)
{
    (void)self;
    uint8_t digest[32];
    if ((*env)->GetArrayLength(env, sha256) != 32)
        return NULL;
    (*env)->GetByteArrayRegion(env, sha256, 0, 32, (jbyte*)digest);
    char out[20];
    lantern_short_form(digest, out);
    return (*env)->NewStringUTF(env, out);
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_clientCreate(
    JNIEnv* env, jobject self, jstring origin, jstring user_agent, jstring platform, jobject transport)
{
    (void)self;
    lantern_error error   = LANTERN_INIT(lantern_error);
    native_client* native = calloc(1, sizeof(native_client));
    if (native == NULL)
        return 0;
    (*env)->GetJavaVM(env, &native->vm);
    native->transport                     = (*env)->NewGlobalRef(env, transport);
    lantern_transport_callbacks callbacks = LANTERN_INIT(lantern_transport_callbacks);
    callbacks.user                        = native;
    callbacks.send                        = transport_send;
    lantern_status status = lantern_transport_create(&callbacks, NULL, &native->lantern_transport, &error);
    if (status == LANTERN_OK)
        status = lantern_random_create_system(NULL, &native->random, &error);
    if (status == LANTERN_OK)
    {
        const char* o = (*env)->GetStringUTFChars(env, origin, NULL);
        const char* u = (*env)->GetStringUTFChars(env, user_agent, NULL);
        const char* p = platform == NULL ? NULL : (*env)->GetStringUTFChars(env, platform, NULL);
        lantern_client_config config = LANTERN_INIT(lantern_client_config);
        config.origin                = o;
        config.user_agent            = u;
        config.platform              = p;
        config.transport             = native->lantern_transport;
        config.random                = native->random;
        /* The client copies the strings */
        status = lantern_client_create(&config, &native->client, &error);
        (*env)->ReleaseStringUTFChars(env, origin, o);
        (*env)->ReleaseStringUTFChars(env, user_agent, u);
        if (p != NULL)
            (*env)->ReleaseStringUTFChars(env, platform, p);
    }
    if (status != LANTERN_OK)
    {
        free_native(env, native);
        throw_error(env, &error);
        return 0;
    }
    return (jlong)(intptr_t)native;
}

JNIEXPORT jobjectArray JNICALL Java_dev_boreale_lantern_Native_clientHandshake(
    JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    native_client* native       = (native_client*)(intptr_t)handle;
    lantern_error error         = LANTERN_INIT(lantern_error);
    lantern_handshake* shake    = NULL;
    const lantern_status status = lantern_client_handshake(native->client, &shake, &error);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    jobjectArray out = (*env)->NewObjectArray(env, 3, (*env)->FindClass(env, "java/lang/String"), NULL);
    (*env)->SetObjectArrayElement(env, out, 0, new_string(env, lantern_handshake_get_uid(shake)));
    (*env)->SetObjectArrayElement(env, out, 1, new_string(env, lantern_handshake_get_name(shake)));
    (*env)->SetObjectArrayElement(env, out, 2, new_string(env, lantern_handshake_get_base(shake)));
    lantern_handshake_free(shake);
    return out;
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_clientFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)self;
    if (handle != 0)
        free_native(env, (native_client*)(intptr_t)handle);
}

/* A Java string as UTF-8, NULL for null; released with release_text */
static const char* text_of(JNIEnv* env, jstring text)
{
    return text == NULL ? NULL : (*env)->GetStringUTFChars(env, text, NULL);
}

static void release_text(JNIEnv* env, jstring text, const char* chars)
{
    if (chars != NULL)
        (*env)->ReleaseStringUTFChars(env, text, chars);
}

/*
 * § 6.2, one page of apps, flattened for the Kotlin side: [next, then id,
 * app_id, name and version_code (as text) of each app]. `next` is "" on the
 * last page.
 */
JNIEXPORT jobjectArray JNICALL Java_dev_boreale_lantern_Native_clientApps(JNIEnv* env, jobject self,
    jlong handle, jstring platform, jstring type, jstring title_id, jstring q, jstring sort, jint page_size,
    jstring cursor)
{
    (void)self;
    native_client* native    = (native_client*)(intptr_t)handle;
    lantern_error error      = LANTERN_INIT(lantern_error);
    const char* p            = text_of(env, platform);
    const char* t            = text_of(env, type);
    const char* i            = text_of(env, title_id);
    const char* s            = text_of(env, q);
    const char* o            = text_of(env, sort);
    const char* c            = text_of(env, cursor);
    lantern_apps_query query = LANTERN_INIT(lantern_apps_query);
    query.platform           = p;
    query.type               = t;
    query.title_id           = i;
    query.q                  = s;
    query.sort               = o;
    query.page_size          = page_size < 0 ? 0 : (uint32_t)page_size;
    query.cursor             = c;
    lantern_apps_page* page  = NULL;
    /* The strings are only read during the call */
    const lantern_status status = lantern_client_apps(native->client, &query, &page, &error);
    release_text(env, platform, p);
    release_text(env, type, t);
    release_text(env, title_id, i);
    release_text(env, q, s);
    release_text(env, sort, o);
    release_text(env, cursor, c);
    if (status == LANTERN_ABSENT)
        return NULL;
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }
    const size_t count = lantern_apps_page_get_items_count(page);
    jobjectArray out   = (*env)->NewObjectArray(
        env, (jsize)(1 + 4 * count), (*env)->FindClass(env, "java/lang/String"), NULL);
    (*env)->SetObjectArrayElement(env, out, 0, new_string(env, lantern_apps_page_get_next(page)));
    for (size_t n = 0; n < count; ++n)
    {
        const lantern_app* app = lantern_apps_page_get_items_at(page, n);
        uint64_t version_code  = 0;
        (void)lantern_app_get_version_code(app, &version_code);
        char digits[24];
        snprintf(digits, sizeof digits, "%llu", (unsigned long long)version_code);
        const jsize at = (jsize)(1 + 4 * n);
        (*env)->SetObjectArrayElement(env, out, at, new_string(env, lantern_app_get_id(app)));
        (*env)->SetObjectArrayElement(env, out, at + 1, new_string(env, lantern_app_get_app_id(app)));
        (*env)->SetObjectArrayElement(env, out, at + 2, new_string(env, lantern_app_get_name(app)));
        (*env)->SetObjectArrayElement(env, out, at + 3, (*env)->NewStringUTF(env, digits));
    }
    lantern_apps_page_free(page);
    return out;
}

/* ------------------------------------------------------------ The server */

/*
 * A library of a few apps held in memory, served anonymously (SPEC.md § 17):
 * the sketch of what an app does with lantern_server_handle(). The apps come
 * from the Kotlin side flattened (FIELDS strings each), their bytes beside.
 */
#define FIELDS 9 /* id, platform, title_id, app_id, type, version_name, name, format, added */

typedef struct served_app
{
    char* fields[FIELDS];
    uint64_t version_code;
    uint8_t* bytes;
    size_t size;
    uint8_t sha256[32];
    char file_name[40];
} served_app;

typedef struct native_server
{
    served_app* apps;
    size_t count;
    lantern_random* random;
    lantern_clock* clock;
    lantern_library* library;
    lantern_server* server;
} native_server;

static lantern_status served_platforms(void* user, lantern_platform_sink* sink, lantern_error* error)
{
    (void)error;
    const native_server* native = user;
    for (size_t i = 0; i < native->count; ++i)
    {
        /* a platform twice is the sink's to refuse: add each once */
        bool seen = false;
        for (size_t before = 0; before < i && !seen; ++before)
            seen = strcmp(native->apps[before].fields[1], native->apps[i].fields[1]) == 0;
        if (seen)
            continue;
        const lantern_status status = lantern_platform_sink_add(sink, native->apps[i].fields[1]);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

/* The server applies the filter itself: every app is given */
static lantern_status served_apps(
    void* user, const lantern_apps_filter* filter, lantern_app_sink* sink, lantern_error* error)
{
    (void)filter;
    (void)error;
    const native_server* native = user;
    for (size_t i = 0; i < native->count; ++i)
    {
        const served_app* app   = &native->apps[i];
        lantern_app_entry entry = LANTERN_INIT(lantern_app_entry);
        entry.id                = app->fields[0];
        entry.platform          = app->fields[1];
        entry.title_id          = app->fields[2];
        entry.app_id            = app->fields[3];
        entry.type              = app->fields[4];
        entry.version_code      = app->version_code;
        entry.version_name      = app->fields[5];
        entry.name              = app->fields[6];
        entry.size              = app->size;
        entry.format            = app->fields[7];
        memcpy(entry.sha256, app->sha256, sizeof entry.sha256);
        entry.added                 = app->fields[8];
        entry.file_name             = app->file_name;
        const lantern_status status = lantern_app_sink_add(sink, &entry);
        if (status != LANTERN_OK)
            return status;
    }
    return LANTERN_OK;
}

/* A package, read from memory */
static lantern_status served_read(
    void* user, uint64_t offset, uint8_t* out, size_t size, size_t* read, lantern_error* error)
{
    (void)error;
    const served_app* app = user;
    *read                 = 0;
    if (offset < app->size)
    {
        *read = size < app->size - offset ? size : (size_t)(app->size - offset);
        memcpy(out, app->bytes + offset, *read);
    }
    return LANTERN_OK;
}

static lantern_status served_file(void* user, lantern_str name, lantern_file_sink* sink, lantern_error* error)
{
    (void)error;
    const native_server* native = user;
    for (size_t i = 0; i < native->count; ++i)
    {
        const served_app* app = &native->apps[i];
        if (strlen(app->file_name) != name.size || memcmp(app->file_name, name.data, name.size) != 0)
            continue;
        lantern_file_info info = LANTERN_INIT(lantern_file_info);
        info.size              = app->size;
        memcpy(info.sha256, app->sha256, sizeof info.sha256);
        lantern_file_reader_callbacks reader = LANTERN_INIT(lantern_file_reader_callbacks);
        reader.user                          = (void*)app;
        reader.read                          = served_read;
        return lantern_file_sink_set(sink, &info, &reader);
    }
    return LANTERN_OK; /* nothing under that name: a 404 */
}

static int64_t served_now(void* user)
{
    (void)user;
    return (int64_t)time(NULL);
}

static void free_server(native_server* native)
{
    if (native == NULL)
        return;
    /* The server first: it borrows the library, the random and the clock */
    lantern_server_free(native->server);
    lantern_library_free(native->library);
    lantern_clock_free(native->clock);
    lantern_random_free(native->random);
    for (size_t i = 0; i < native->count; ++i)
    {
        for (size_t f = 0; f < FIELDS; ++f)
            free(native->apps[i].fields[f]);
        free(native->apps[i].bytes);
    }
    free(native->apps);
    free(native);
}

/* A copy of a C string (strdup is POSIX's, not C11's) */
static char* duplicate(const char* chars)
{
    const size_t size = strlen(chars) + 1;
    char* copy        = malloc(size);
    if (copy != NULL)
        memcpy(copy, chars, size);
    return copy;
}

/* A copy of a Java string's UTF-8; NULL for null */
static char* copy_text(JNIEnv* env, jstring text)
{
    if (text == NULL)
        return NULL;
    const char* chars = (*env)->GetStringUTFChars(env, text, NULL);
    char* copy        = chars == NULL ? NULL : duplicate(chars);
    if (chars != NULL)
        (*env)->ReleaseStringUTFChars(env, text, chars);
    return copy;
}

JNIEXPORT jlong JNICALL Java_dev_boreale_lantern_Native_serverCreate(JNIEnv* env, jobject self, jstring uid,
    jstring name, jstring base, jstring scheme, jobjectArray fields, jlongArray version_codes,
    jobjectArray files)
{
    (void)self;
    lantern_error error   = LANTERN_INIT(lantern_error);
    native_server* native = calloc(1, sizeof(native_server));
    if (native == NULL)
        return 0;
    native->count = (size_t)(*env)->GetArrayLength(env, files);
    native->apps  = calloc(native->count > 0 ? native->count : 1, sizeof(served_app));
    jlong* codes  = (*env)->GetLongArrayElements(env, version_codes, NULL);
    bool built    = native->apps != NULL && codes != NULL;
    for (size_t i = 0; built && i < native->count; ++i)
    {
        served_app* app = &native->apps[i];
        for (size_t f = 0; f < FIELDS; ++f)
        {
            jstring text   = (jstring)(*env)->GetObjectArrayElement(env, fields, (jsize)(i * FIELDS + f));
            app->fields[f] = copy_text(env, text);
            built          = built && app->fields[f] != NULL;
        }
        jbyteArray bytes = (jbyteArray)(*env)->GetObjectArrayElement(env, files, (jsize)i);
        app->size        = (size_t)(*env)->GetArrayLength(env, bytes);
        app->bytes       = malloc(app->size > 0 ? app->size : 1);
        built            = built && app->bytes != NULL;
        if (!built)
            break;
        (*env)->GetByteArrayRegion(env, bytes, 0, (jsize)app->size, (jbyte*)app->bytes);
        app->version_code = (uint64_t)codes[i];
        lantern_sha256(app->bytes, app->size, app->sha256);
        char hex[65];
        lantern_digest_to_hex(app->sha256, hex);
        snprintf(app->file_name, sizeof app->file_name, "f_%.24s", hex);
    }
    if (codes != NULL)
        (*env)->ReleaseLongArrayElements(env, version_codes, codes, JNI_ABORT);
    lantern_status status = built ? LANTERN_OK : LANTERN_ERROR_USAGE;
    if (!built)
        lantern_error_set(&error, LANTERN_ERROR_USAGE, "the apps could not be copied");
    if (status == LANTERN_OK)
        status = lantern_random_create_system(NULL, &native->random, &error);
    if (status == LANTERN_OK)
    {
        lantern_clock_callbacks clock_callbacks = LANTERN_INIT(lantern_clock_callbacks);
        clock_callbacks.unix_seconds            = served_now;
        status = lantern_clock_create(&clock_callbacks, NULL, &native->clock, &error);
    }
    if (status == LANTERN_OK)
    {
        lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
        callbacks.user                      = native;
        callbacks.platforms                 = served_platforms;
        callbacks.apps                      = served_apps;
        callbacks.file                      = served_file;
        status = lantern_library_create(&callbacks, NULL, &native->library, &error);
    }
    if (status == LANTERN_OK)
    {
        char* u                        = copy_text(env, uid);
        char* n                        = copy_text(env, name);
        char* b                        = copy_text(env, base);
        char* s                        = copy_text(env, scheme);
        lantern_server_options options = LANTERN_INIT(lantern_server_options);
        options.uid                    = u;
        options.name                   = n;
        options.base                   = b;
        options.scheme                 = s;
        options.software_name          = "lantern-sdk Kotlin example";
        options.software_version       = "0.1";
        /* The server copies what it keeps of the options */
        status = lantern_server_create(
            &options, native->library, native->random, native->clock, NULL, &native->server, &error);
        free(u);
        free(n);
        free(b);
        free(s);
    }
    if (status != LANTERN_OK)
    {
        free_server(native);
        throw_error(env, &error);
        return 0;
    }
    return (jlong)(intptr_t)native;
}

/* The Java strings of an array as lantern_headers (names and values, UTF-8, kept in `texts`) */
static size_t read_headers(JNIEnv* env, jobjectArray lines, lantern_header** headers, char*** texts)
{
    const jsize count = lines == NULL ? 0 : (*env)->GetArrayLength(env, lines);
    const size_t n    = (size_t)count / 2;
    *headers          = calloc(n > 0 ? n : 1, sizeof(lantern_header));
    *texts            = calloc(n > 0 ? 2 * n : 1, sizeof(char*));
    if (*headers == NULL || *texts == NULL)
        return 0;
    for (size_t i = 0; i < n; ++i)
    {
        for (size_t half = 0; half < 2; ++half)
        {
            jstring line = (jstring)(*env)->GetObjectArrayElement(env, lines, (jsize)(2 * i + half));
            char* copy   = copy_text(env, line);
            (*texts)[2 * i + half] = copy;
            const lantern_str text = { copy != NULL ? copy : "", copy != NULL ? strlen(copy) : 0 };
            if (half == 0)
                (*headers)[i].name = text;
            else
                (*headers)[i].value = text;
        }
    }
    return n;
}

/*
 * lantern_server_handle(): the request as the Kotlin HTTP server parsed it,
 * the answer as an HttpResponse. A file's bytes are read whole into the
 * body: right for the packages of an example held in memory, not for a
 * console's (send the head, then read_file() by pieces, as examples/demo_server.c).
 */
JNIEXPORT jobject JNICALL Java_dev_boreale_lantern_Native_serverHandle(JNIEnv* env, jobject self,
    jlong handle, jstring method, jstring target, jobjectArray headers, jbyteArray body, jstring scheme,
    jstring remote)
{
    (void)self;
    native_server* native   = (native_server*)(intptr_t)handle;
    lantern_error error     = LANTERN_INIT(lantern_error);
    char* m                 = copy_text(env, method);
    char* t                 = copy_text(env, target);
    char* s                 = copy_text(env, scheme);
    char* r                 = copy_text(env, remote);
    lantern_header* lines   = NULL;
    char** texts            = NULL;
    const size_t line_count = read_headers(env, headers, &lines, &texts);
    const jsize body_size   = body == NULL ? 0 : (*env)->GetArrayLength(env, body);
    uint8_t* body_bytes     = malloc(body_size > 0 ? (size_t)body_size : 1);
    if (body_size > 0 && body_bytes != NULL)
        (*env)->GetByteArrayRegion(env, body, 0, body_size, (jbyte*)body_bytes);

    lantern_server_request request    = LANTERN_INIT(lantern_server_request);
    request.method                    = (lantern_str) { m != NULL ? m : "", m != NULL ? strlen(m) : 0 };
    request.target                    = (lantern_str) { t != NULL ? t : "", t != NULL ? strlen(t) : 0 };
    request.headers                   = lines;
    request.header_count              = line_count;
    request.body                      = body_bytes;
    request.body_size                 = (size_t)body_size;
    request.scheme                    = (lantern_str) { s != NULL ? s : "", s != NULL ? strlen(s) : 0 };
    request.remote                    = (lantern_str) { r != NULL ? r : "", r != NULL ? strlen(r) : 0 };
    lantern_server_response* response = NULL;
    const lantern_status status       = lantern_server_handle(native->server, &request, &response, &error);

    free(m);
    free(t);
    free(s);
    free(r);
    for (size_t i = 0; texts != NULL && i < 2 * line_count; ++i)
        free(texts[i]);
    free(texts);
    free(lines);
    free(body_bytes);
    if (status != LANTERN_OK)
    {
        throw_error(env, &error);
        return NULL;
    }

    const size_t count = lantern_server_response_header_count(response);
    jobjectArray out_lines
        = (*env)->NewObjectArray(env, (jsize)(2 * count), (*env)->FindClass(env, "java/lang/String"), NULL);
    for (size_t i = 0; i < count; ++i)
    {
        const lantern_header header = lantern_server_response_header(response, i);
        (*env)->SetObjectArrayElement(env, out_lines, (jsize)(2 * i), new_string(env, header.name));
        (*env)->SetObjectArrayElement(env, out_lines, (jsize)(2 * i + 1), new_string(env, header.value));
    }
    uint64_t length     = 0;
    lantern_str held    = lantern_server_response_body(response);
    jbyteArray out_body = NULL;
    if (lantern_server_response_file(response, &length))
    {
        uint8_t* bytes    = malloc(length > 0 ? (size_t)length : 1);
        uint64_t position = 0;
        while (bytes != NULL && position < length)
        {
            size_t read = 0;
            if (lantern_server_response_read_file(
                    response, position, bytes + position, (size_t)(length - position), &read, NULL)
                    != LANTERN_OK
                || read == 0)
                break;
            position += read;
        }
        out_body = (*env)->NewByteArray(env, (jsize)position);
        if (position > 0)
            (*env)->SetByteArrayRegion(env, out_body, 0, (jsize)position, (const jbyte*)bytes);
        free(bytes);
    }
    else
    {
        out_body = (*env)->NewByteArray(env, (jsize)held.size);
        if (held.size > 0)
            (*env)->SetByteArrayRegion(env, out_body, 0, (jsize)held.size, (const jbyte*)held.data);
    }
    const jint answered = (jint)lantern_server_response_status(response);
    lantern_server_response_free(response);

    jclass type    = (*env)->FindClass(env, "dev/boreale/lantern/HttpResponse");
    jmethodID make = (*env)->GetMethodID(env, type, "<init>", "(I[Ljava/lang/String;[B)V");
    return (*env)->NewObject(env, type, make, answered, out_lines, out_body);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverShutdown(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    if (handle != 0)
        lantern_server_shutdown(((native_server*)(intptr_t)handle)->server);
}

JNIEXPORT void JNICALL Java_dev_boreale_lantern_Native_serverFree(JNIEnv* env, jobject self, jlong handle)
{
    (void)env;
    (void)self;
    free_server((native_server*)(intptr_t)handle);
}
