// A minimal HTTP/1.1 listener over POSIX sockets, for the demo server and
// the conformance run: it accepts a connection, hands it to a thread of its
// own (so that a slow or silent client holds nobody back; `max_connections`
// at once, then a 429 without reading), which reads one request (the head,
// then a body of Content-Length bytes) within `deadline` in all, has the
// Server answer, writes the answer and closes (Connection: close). A body
// above `max_body` is not buffered when `max_stream` allows it: the server
// reads it from the connection piece by piece (ServerRequest::stream), as
// the save uploads do, and answers 413 on the routes that take none. Plain
// HTTP, on loopback unless the app names another address; no TLS, no
// keep-alive, no chunked request bodies. The responses the server holds (a
// long poll waiting for an event, an event stream: see ServerResponse) go on
// in the thread of their connection, joined when they end or when the listener
// goes; 64 held at most at once, then a 429. Never for production: an app puts
// Server::handle() behind the HTTP server of its platform.
#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

#include <lantern/server.hpp>

namespace lantern::posix
{

struct ListenerState;

struct ListenOptions
{
    // An address (not a name): loopback by default.
    std::string_view host = "127.0.0.1";
    // 0: a free port, which port() says.
    std::uint16_t port = 0;
    // For each read and write on a connection: a client that stalls is dropped.
    std::chrono::milliseconds timeout = std::chrono::seconds(15);
    // For the whole request, head and buffered body, from the accept: a client that sends a byte
    // every few seconds is dropped too. A streamed body (`max_stream`) and a response have the same time
    // and, besides, what their size needs at `min_rate`: one that is read or sent a byte at a time is
    // dropped as well.
    std::chrono::milliseconds deadline = std::chrono::seconds(30);
    // The slowest pace taken for a streamed body or a response, in bytes per second; 0: no allowance for
    // the size, `deadline` alone.
    std::uint64_t min_rate = 4096;
    // The connections served at once, held ones included; past it a new one is a 429 at once.
    std::size_t max_connections = 64;
    // The largest body taken (Content-Length); a larger one is a 413.
    std::size_t max_body = std::size_t { 1 } << 20;
    // The largest body streamed rather than buffered (a body above `max_body`
    // and up to this); a larger one is a 413. 0: none is streamed.
    std::uint64_t max_stream = 0;
};

class HttpListener
{
  public:
    // Listens at once. `server` must outlive the listener.
    [[nodiscard]] static Result<HttpListener> listen(const Server& server, const ListenOptions& options = {});

    HttpListener(const HttpListener&)            = delete;
    HttpListener& operator=(const HttpListener&) = delete;
    HttpListener(HttpListener&& other) noexcept;
    HttpListener& operator=(HttpListener&& other) noexcept;
    ~HttpListener();

    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

    // Waits up to `wait` for a connection and takes it (a thread answers it): true when one was.
    [[nodiscard]] Result<bool> serve_one(std::chrono::milliseconds wait);
    // Takes connections until `stop` is set (checked every 100 ms). They go on in their
    // threads, which end with the listener, or when the server shuts down (Server::shutdown()).
    void serve(const std::atomic<bool>& stop);

  private:
    HttpListener(const Server& server, const ListenOptions& options, int fd, std::uint16_t port);

    std::shared_ptr<ListenerState> state_;
    std::chrono::milliseconds timeout_;
    int fd_             = -1;
    std::uint16_t port_ = 0;
};

} // namespace lantern::posix
