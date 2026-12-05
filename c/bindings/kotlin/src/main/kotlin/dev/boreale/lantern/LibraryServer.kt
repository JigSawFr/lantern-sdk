// A sketch of a Lantern server for Kotlin, over the C API through JNI
// (../c/lantern_jni.c): lantern_server_handle() is the whole server, with no
// HTTP stack of its own. The app's HTTP server (HttpServerExample.kt here, on
// the JDK's; Ktor, NanoHTTPD or OkHttp's MockWebServer on Android) parses a
// request, hands it to handle() and sends back what it answers.
package dev.boreale.lantern

import java.security.MessageDigest

/** One app the library serves (SPEC.md 6.1), with its package held in memory. */
class ServedApp(
    val platform: String,
    val titleId: String,
    val appId: String,
    val versionCode: Long,
    val versionName: String,
    val name: String,
    val bytes: ByteArray,
    val type: String = "base",
    val format: String = "nsp",
    /** A UTC time: 2026-10-10T12:00:00Z. */
    val added: String = "2026-01-01T00:00:00Z",
) {
    /** What identifies the package makes its id: the same call, the same app. */
    internal val id: String
        get() {
            val key = listOf(platform, appId, versionCode.toString(), format).joinToString("\u001f") + "\u001f"
            val hex = MessageDigest.getInstance("SHA-256").digest(key.toByteArray()).joinToString("") { "%02x".format(it) }
            return "a_" + hex.take(18)
        }
}

/**
 * A lantern_server over a library of a few apps held in memory, anonymous
 * and public. Safe to call from several threads (an HTTP server's pool);
 * close it after the HTTP server stopped. Accounts, saves, events and the
 * rest follow the same pattern, one native function per C call.
 */
class LibraryServer(
    uid: String,
    name: String,
    apps: List<ServedApp>,
    base: String = "/api/lantern",
    /** The scheme a request came by when its own says none: "https" or "http". */
    scheme: String = "https",
) : AutoCloseable {
    private var handle: Long = Native.serverCreate(
        uid,
        name,
        base,
        scheme,
        apps.flatMap {
            listOf(it.id, it.platform, it.titleId, it.appId, it.type, it.versionName, it.name, it.format, it.added)
        }.toTypedArray(),
        apps.map { it.versionCode }.toLongArray(),
        apps.map { it.bytes }.toTypedArray(),
    )

    /**
     * lantern_server_handle(): the answer to a request as the HTTP server parsed it. `target` is the path and
     * the query as sent, `headers` are name, value, name, value…; a file's bytes are read whole into the
     * body (right for packages held in memory).
     */
    fun handle(
        method: String,
        target: String,
        headers: Array<String> = emptyArray(),
        body: ByteArray = ByteArray(0),
        scheme: String? = null,
        remote: String? = null,
    ): HttpResponse {
        check(handle != 0L) { "closed" }
        return Native.serverHandle(handle, method, target, headers, body, scheme, remote)
    }

    /** lantern_server_shutdown(): ends the streams and the held long polls; call it before closing the connections. */
    fun shutdown() {
        check(handle != 0L) { "closed" }
        Native.serverShutdown(handle)
    }

    override fun close() {
        if (handle != 0L) {
            Native.serverFree(handle)
            handle = 0L
        }
    }
}
