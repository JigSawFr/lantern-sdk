// The HTTP side of the server example: the JDK's own com.sun.net.httpserver
// (no dependency; on Android, take Ktor or NanoHTTPD, the calls are the same)
// parses each request, LibraryServer.handle() answers it. Plain HTTP: put TLS
// before it (a reverse proxy) or on the HTTP server, and say so with `scheme`.
package dev.boreale.lantern

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors

// What the HTTP server writes itself, from the answer's body
private val framing = setOf("content-length", "transfer-encoding", "connection")

/** Starts an HTTP server on `port` (0: any) of the loopback, handing every request to `server`; stop() it first. */
fun serveOnLoopback(server: LibraryServer, port: Int = 0): HttpServer {
    val http = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0)
    http.executor = Executors.newFixedThreadPool(4)
    http.createContext("/") { exchange -> answer(server, exchange) }
    http.start()
    return http
}

/** Stops an HTTP server of serveOnLoopback() and its threads. */
fun stopServing(http: HttpServer) {
    http.stop(0)
    (http.executor as java.util.concurrent.ExecutorService).shutdownNow()
}

private fun answer(server: LibraryServer, exchange: HttpExchange) {
    exchange.use {
        val headers = exchange.requestHeaders.flatMap { (name, values) -> values.flatMap { listOf(name, it) } }
        val reply = try {
            server.handle(
                exchange.requestMethod,
                exchange.requestURI.rawPath + (exchange.requestURI.rawQuery?.let { "?$it" } ?: ""),
                headers.toTypedArray(),
                exchange.requestBody.readBytes(),
                scheme = "http",
                remote = exchange.remoteAddress.address.hostAddress,
            )
        } catch (_: LanternException) {
            // A misuse of the C API (§ 17): the HTTP server's own 500
            exchange.sendResponseHeaders(500, -1)
            return
        }
        for (i in 0 until reply.headers.size step 2) {
            if (reply.headers[i].lowercase() !in framing) exchange.responseHeaders.add(reply.headers[i], reply.headers[i + 1])
        }
        // HEAD and 304 carry no body; the JDK wants -1 for them
        val bodyless = exchange.requestMethod == "HEAD" || reply.status == 304 || reply.status == 204
        exchange.sendResponseHeaders(reply.status, if (bodyless) -1 else reply.body.size.toLong())
        if (!bodyless) exchange.responseBody.write(reply.body)
    }
}
