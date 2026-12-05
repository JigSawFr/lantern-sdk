// The Kotlin server example against the real library: an HTTP server of the
// JDK's hands requests to lantern_server_handle(), and the Kotlin client (and
// plain HTTP) read what it answers.
package dev.boreale.lantern

import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private const val UID = "0d9f4a7e-6b1c-4c5e-9a3d-2f8b7e1c4a60"

/** The client's Transport over HttpURLConnection (no redirect, the request's headers as they are). */
private val network = Transport { method, url, headers, body ->
    val connection = URI(url).toURL().openConnection(java.net.Proxy.NO_PROXY) as HttpURLConnection
    connection.requestMethod = method
    connection.instanceFollowRedirects = false
    for (i in headers.indices step 2) connection.setRequestProperty(headers[i], headers[i + 1])
    if (body.isNotEmpty()) {
        connection.doOutput = true
        connection.outputStream.use { it.write(body) }
    }
    val status = connection.responseCode
    val lines = connection.headerFields.filterKeys { it != null }.flatMap { (name, values) -> values.flatMap { listOf(name, it) } }
    HttpResponse(status, lines.toTypedArray(), (if (status < 400) connection.inputStream else connection.errorStream).use { it.readBytes() })
}

class ServerTest {
    private val frostline = ByteArray(5000) { (it * 7 % 251).toByte() }
    private val library = LibraryServer(
        UID,
        "Kotlin example shelf",
        listOf(
            ServedApp("switch", "0100ABCD00010000", "0100ABCD00010000", 65536, "1.0.0", "Frostline Tales", frostline),
            ServedApp("switch", "0100ABCD00010000", "0100ABCD00010800", 131072, "1.1.0", "Frostline Tales", ByteArray(64) { 9 }, type = "update"),
            ServedApp("android", "dev.example.pocket", "dev.example.pocket", 3, "0.3", "Pocket Tales", ByteArray(10), format = "apk"),
        ),
        scheme = "http",
    )
    private val http = serveOnLoopback(library)
    private val origin = "http://127.0.0.1:${http.address.port}"

    @AfterTest
    fun stop() {
        stopServing(http)
        library.close()
    }

    @Test
    fun theClientReadsTheServer() {
        Client(origin, "LanternKotlin/0.5", "switch", network).use {
            val shake = assertNotNull(it.handshake())
            assertEquals(UID, shake.uid)
            assertEquals("Kotlin example shelf", shake.name)
            assertEquals("/api/lantern", shake.base)
            val page = assertNotNull(it.apps(AppsQuery(platform = "switch")))
            assertEquals(listOf("0100ABCD00010000", "0100ABCD00010800"), page.items.map { app -> app.appId }.sorted())
            val update = assertNotNull(it.apps(AppsQuery(type = "update"))).items.single()
            assertEquals(131072L, update.versionCode)
        }
    }

    @Test
    fun aPackageComesWholeAndByRange() {
        val app = Client(origin, "LanternKotlin/0.5", "switch", network).use {
            it.handshake()
            assertNotNull(it.apps(AppsQuery(q = "frostline", type = "base"))).items.single()
        }
        val listing = String(network.send("GET", "$origin/api/lantern/v1/apps?type=base&platform=switch", emptyArray(), ByteArray(0)).body)
        val file = Regex("\"file\"\\s*:\\s*\"([^\"]+)\"").find(listing)!!.groupValues[1]
        val url = if (file.startsWith("http")) file else origin + file
        val whole = network.send("GET", url, emptyArray(), ByteArray(0))
        assertEquals(200, whole.status)
        assertContentEquals(frostline, whole.body)
        assertEquals(MessageDigest.getInstance("SHA-256").digest(frostline).toList(), MessageDigest.getInstance("SHA-256").digest(whole.body).toList())
        val part = network.send("GET", url, arrayOf("Range", "bytes=100-199"), ByteArray(0))
        assertEquals(206, part.status)
        assertContentEquals(frostline.copyOfRange(100, 200), part.body)
        assertEquals("Frostline Tales", app.name)
    }

    @Test
    fun aMissingRouteIsProblemJson() {
        val missing = network.send("GET", "$origin/api/lantern/v1/nothing", emptyArray(), ByteArray(0))
        assertEquals(404, missing.status)
        val type = missing.headers.toList().chunked(2).first { (name, _) -> name.equals("Content-Type", true) }[1]
        assertTrue(type.startsWith("application/problem+json"), type)
    }

    @Test
    fun handleWithoutAnHttpServer() {
        val reply = library.handle("GET", "/.well-known/lantern", arrayOf("Host", "shelf.example.org"))
        assertEquals(200, reply.status)
        assertTrue("Kotlin example shelf" in String(reply.body))
    }

    @Test
    fun aClosedServerRefuses() {
        val other = LibraryServer(UID, "Other", emptyList())
        other.close()
        other.close() // twice is fine
        assertFailsWith<IllegalStateException> { other.handle("GET", "/") }
    }

    @Test
    fun aBadUidIsAnException() {
        assertFailsWith<LanternException> { LibraryServer("not-a-uid", "Bad", emptyList()) }
    }
}
