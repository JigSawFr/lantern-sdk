// The Kotlin binding against the real library: the specification's example
// documents (spec/examples/v1) answered by a Transport of Kotlin.
package dev.boreale.lantern

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private val examples = File(System.getProperty("lantern.examples"))

private fun example(name: String): ByteArray = File(examples, name).readBytes()

private val json = listOf("Content-Type", "application/json")

/** A server that answers from the examples and keeps what it was asked. */
private class ExampleServer(private val apps: ByteArray = example("apps.json")) : Transport {
    val requests = mutableListOf<String>()

    override fun send(method: String, url: String, headers: Array<String>, body: ByteArray): HttpResponse {
        requests += "$method $url"
        return when {
            url.endsWith("/.well-known/lantern") -> HttpResponse(200, json.toTypedArray(), example("handshake.json"))
            url.contains("/apps") -> HttpResponse(200, json.toTypedArray(), apps)
            else -> HttpResponse(
                404,
                arrayOf("Content-Type", "application/problem+json"),
                example("problem.json"),
            )
        }
    }
}

class LanternTest {
    private fun client(server: Transport) =
        Client("https://shelf.example.org", "LanternKotlin/0.5", "switch", server)

    @Test
    fun version() {
        assertTrue(Lantern.version >= 1)
    }

    @Test
    fun shortForm() {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest("abc".toByteArray())
        assertEquals("BA78 16BF 8F01 CFEA", Lantern.shortForm(digest))
        assertFailsWith<IllegalArgumentException> { Lantern.shortForm(ByteArray(3)) }
    }

    @Test
    fun handshake() {
        val server = ExampleServer()
        client(server).use {
            val shake = assertNotNull(it.handshake())
            assertEquals("Living room shelf", shake.name)
            assertEquals("/api/lantern", shake.base)
        }
        assertEquals(listOf("GET https://shelf.example.org/.well-known/lantern"), server.requests)
    }

    @Test
    fun apps() {
        val server = ExampleServer()
        client(server).use {
            it.handshake() // the families come after it
            val page = assertNotNull(it.apps(AppsQuery(type = "update", pageSize = 2)))
            assertTrue(page.items.isNotEmpty())
            val update = page.items.first { app -> app.appId == "0100ABCD00010800" }
            assertEquals("Frostline Tales", update.name)
            assertEquals(196608L, update.versionCode)
        }
        // The query reaches the server as § 6.2 writes it
        val asked = server.requests.last()
        assertTrue("type=update" in asked && "page_size=2" in asked, asked)
    }

    @Test
    fun serverErrorBecomesAnException() {
        val failing = Transport { _, _, _, _ ->
            HttpResponse(404, arrayOf("Content-Type", "application/problem+json"), example("problem.json"))
        }
        client(failing).use {
            val failure = assertFailsWith<LanternException> { it.handshake() }
            assertEquals(404, failure.httpStatus)
        }
    }

    @Test
    fun transportFailureBecomesAnException() {
        val broken = Transport { _, _, _, _ -> throw java.io.IOException("no route") }
        client(broken).use {
            assertFailsWith<LanternException> { it.handshake() }
        }
    }

    @Test
    fun closedClientRefuses() {
        val closed = client(ExampleServer())
        closed.close()
        closed.close() // twice is fine
        assertFailsWith<IllegalStateException> { closed.handshake() }
    }

    @Test
    fun badOriginIsAnException() {
        assertFailsWith<LanternException> {
            Client("http://shelf.example.org", "LanternKotlin/0.5", null, ExampleServer())
        }
    }
}
