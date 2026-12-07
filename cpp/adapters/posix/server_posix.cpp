#include "server_posix.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "tcp.hpp"

namespace lantern::posix
{

namespace
{

constexpr std::size_t max_head    = std::size_t { 64 } * 1024;
constexpr std::size_t max_headers = 100;
constexpr std::size_t file_buffer = std::size_t { 64 } * 1024;

bool same_name(std::string_view a, std::string_view b) noexcept
{
    return a.size() == b.size()
        && std::equal(a.begin(), a.end(), b.begin(),
            [](char x, char y)
            {
                const auto lower
                    = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
                return lower(x) == lower(y);
            });
}

std::string_view trim(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}

// An IMF-fixdate (RFC 9110 § 5.6.7), which no locale changes.
std::string http_date(std::time_t when)
{
    static constexpr std::array days { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static constexpr std::array months { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
        "Nov", "Dec" };
    std::tm parts {};
    gmtime_r(&when, &parts);
    std::array<char, 40> out {};
    const int written = std::snprintf(out.data(), out.size(), "%s, %02d %s %04d %02d:%02d:%02d GMT",
        days.at(static_cast<std::size_t>(parts.tm_wday)), parts.tm_mday,
        months.at(static_cast<std::size_t>(parts.tm_mon)), parts.tm_year + 1900, parts.tm_hour, parts.tm_min,
        parts.tm_sec);
    return { out.data(), written > 0 ? static_cast<std::size_t>(written) : 0 };
}

bool clean(std::string_view text) noexcept
{
    return std::ranges::none_of(text, [](char c) { return c == '\r' || c == '\n' || c == '\0'; });
}

// Writes the status line, the headers, `Date` and `Connection: close`: false when the client is gone.
bool send_head(http1::TcpSocket& socket, const ServerResponse& response)
{
    std::string head("HTTP/1.1 ");
    head.append(std::to_string(response.status));
    head.push_back(' ');
    head.append(status_text(response.status));
    head.append("\r\n");
    for (const auto& [name, value] : response.headers.entries())
    {
        if (!clean(name) || !clean(value))
            continue;
        head.append(name);
        head.append(": ");
        head.append(value);
        head.append("\r\n");
    }
    head.append("Date: ");
    head.append(http_date(std::time(nullptr)));
    head.append("\r\nConnection: close\r\n\r\n");
    return static_cast<bool>(socket.write(std::span<const char>(head.data(), head.size())));
}

// How long a body may take in all: the deadline, and the time its bytes need at the slowest pace taken.
// A client that reads or sends a byte every `timeout` seconds keeps each read alive, not the whole.
struct Pace
{
    std::chrono::milliseconds deadline { 30000 };
    std::uint64_t min_rate = 4096; // bytes per second

    [[nodiscard]] std::chrono::steady_clock::time_point until(std::uint64_t bytes) const noexcept
    {
        const std::uint64_t seconds = min_rate == 0 ? 0 : bytes / min_rate;
        const auto grace            = std::chrono::seconds(static_cast<std::chrono::seconds::rep>(
            std::min<std::uint64_t>(seconds, std::uint64_t { 7 } * 24 * 3600)));
        return std::chrono::steady_clock::now() + deadline + grace;
    }
};

// Writes the answer: the head, then the body, or the file's bytes read piece by piece, all within what
// `pace` allows for its size.
void send_response(http1::TcpSocket& socket, const ServerResponse& response, const Pace& pace = {})
{
    if (!send_head(socket, response))
        return;
    if (!response.file)
    {
        // In pieces, the pace checked between them
        const auto until = pace.until(response.body.size());
        std::size_t sent = 0;
        while (sent < response.body.size())
        {
            if (std::chrono::steady_clock::now() > until)
                return;
            const std::size_t take = std::min(response.body.size() - sent, file_buffer);
            if (!socket.write(std::span<const char>(response.body.data() + sent, take)))
                return;
            sent += take;
        }
        return;
    }
    const auto until = pace.until(response.file->length);
    std::string buffer(file_buffer, '\0');
    std::uint64_t offset = response.file->offset;
    std::uint64_t left   = response.file->length;
    while (left != 0)
    {
        const std::size_t want = static_cast<std::size_t>(std::min<std::uint64_t>(left, buffer.size()));
        const auto got
            = response.file->reader->read(offset, std::as_writable_bytes(std::span(buffer.data(), want)));
        // The file shrank under us: stop rather than lie about the length
        if (!got || *got == 0)
            return;
        if (std::chrono::steady_clock::now() > until)
            return;
        if (!socket.write(std::span<const char>(buffer.data(), *got)))
            return;
        offset += *got;
        left -= *got;
    }
}

void set_timeouts(int fd, std::chrono::milliseconds timeout) noexcept
{
    timeval tv {};
    tv.tv_sec  = static_cast<decltype(tv.tv_sec)>(timeout.count() / 1000);
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeout.count() % 1000) * 1000);
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}

std::string peer_address(int fd)
{
    sockaddr_storage address {};
    socklen_t length = sizeof address;
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        return {};
    std::array<char, INET6_ADDRSTRLEN> text {};
    if (address.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&address)->sin_addr, text.data(),
            static_cast<socklen_t>(text.size()));
    else if (address.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&address)->sin6_addr, text.data(),
            static_cast<socklen_t>(text.size()));
    return text.data();
}

// A body left on the connection, read when the server asks: first what came
// with the head, then the socket's.
class SocketBody final : public BodyReader
{
  public:
    SocketBody(http1::TcpSocket& socket, std::string_view arrived,
        std::chrono::steady_clock::time_point until) noexcept
        : socket_(&socket)
        , arrived_(arrived)
        , until_(until)
    {
    }

    Result<std::size_t> read(std::span<std::byte> buffer) override
    {
        if (!arrived_.empty())
        {
            const std::size_t take = std::min(buffer.size(), arrived_.size());
            std::memcpy(buffer.data(), arrived_.data(), take);
            arrived_.remove_prefix(take);
            return take;
        }
        // The whole body has its time, whatever the pace of each read
        if (std::chrono::steady_clock::now() > until_)
            return fail(Category::transport, "the body took too long");
        const auto got
            = socket_->read(std::span<char>(reinterpret_cast<char*>(buffer.data()), buffer.size()));
        if (!got)
            return fail(Category::transport, "the connection was cut");
        return *got;
    }

  private:
    http1::TcpSocket* socket_;
    std::string_view arrived_;
    std::chrono::steady_clock::time_point until_;
};

// Everything a connection owns once its request is read, on the heap: a request the server holds (a long
// poll, a stream) is answered later, by a thread, from the views into these.
struct Exchange
{
    explicit Exchange(int fd) noexcept
        : socket(fd)
    {
    }

    http1::TcpSocket socket;
    std::string head_text;
    std::string body;
    std::string remote;
    std::vector<Header> headers;
    ParsedTarget parsed;
    std::vector<QueryParam> query;
    ServerRequest request;
    Pace pace;
};

// How often a held connection looks at its client and at the server's events.
constexpr std::chrono::milliseconds hold_step { 20 };
// The connections held at once, long polls and streams together.
constexpr std::size_t max_held = 64;
// The connections the system queues for accept() while the listener is busy.
constexpr int listen_backlog = 128;

// Waits up to `step` for the client to say something: false once it has left. What it sends meanwhile (a
// request pipelined behind this one) is dropped: the connection closes after the answer.
bool client_stays(int fd, std::chrono::milliseconds step) noexcept
{
    pollfd watched {};
    watched.fd     = fd;
    watched.events = POLLIN;
    int ready      = 0;
    do
        ready = ::poll(&watched, 1, static_cast<int>(step.count()));
    while (ready < 0 && errno == EINTR);
    if (ready < 0)
        return false;
    if (ready == 0)
        return true;
    if ((watched.revents & (POLLERR | POLLNVAL)) != 0)
        return false;
    std::array<char, 256> sink {};
    const auto got = ::recv(fd, sink.data(), sink.size(), MSG_DONTWAIT);
    if (got > 0)
        return true;
    // Nothing to read after all (or an interrupt) is a client still there; 0 is its end of the stream
    const int error = errno;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    if (error == EWOULDBLOCK)
        return got < 0;
#endif
    return got < 0 && (error == EAGAIN || error == EINTR);
}

} // namespace

namespace
{

// Waits until `fd` has something to read: false at the deadline, when the listener closes, or on an error.
// Sliced, so that a closing listener does not wait out a stalled client.
bool wait_readable(
    int fd, const std::atomic<bool>& closing, std::chrono::steady_clock::time_point deadline) noexcept
{
    using namespace std::chrono;
    for (;;)
    {
        if (closing.load())
            return false;
        const auto left = duration_cast<milliseconds>(deadline - steady_clock::now());
        if (left.count() <= 0)
            return false;
        pollfd watched {};
        watched.fd      = fd;
        watched.events  = POLLIN;
        const int ready = ::poll(&watched, 1, static_cast<int>(std::min<long long>(left.count(), 100)));
        if (ready > 0)
            return true;
        if (ready < 0 && errno != EINTR)
            return false;
    }
}

} // namespace

// What the threads of a listener share: its settings, the threads that serve a connection (each reads one
// request and answers it, or holds it: a long poll, a stream), and whether the listener is closing.
struct ListenerState
{
    struct Entry
    {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };

    const Server* server = nullptr;
    std::chrono::milliseconds deadline { 0 };
    std::uint64_t min_rate      = 0;
    std::size_t max_body        = 0;
    std::uint64_t max_stream    = 0;
    std::size_t max_connections = 0;
    std::mutex mutex;
    std::vector<Entry> entries;
    std::atomic<bool> closing { false };
    // The connections held at once, long polls and streams together
    std::atomic<std::size_t> held { 0 };

    // Joins the threads that are over; the number still running.
    std::size_t reap()
    {
        std::vector<Entry> over;
        {
            const std::scoped_lock lock(mutex);
            for (std::size_t i = 0; i < entries.size();)
            {
                if (entries[i].done->load())
                {
                    over.push_back(std::move(entries[i]));
                    entries.erase(entries.begin() + static_cast<std::ptrdiff_t>(i));
                }
                else
                    ++i;
            }
        }
        for (Entry& entry : over)
            entry.thread.join();
        const std::scoped_lock lock(mutex);
        return entries.size();
    }

    void close()
    {
        closing.store(true);
        std::vector<Entry> all;
        {
            const std::scoped_lock lock(mutex);
            all = std::move(entries);
            entries.clear();
        }
        for (Entry& entry : all)
            entry.thread.join();
    }
};

namespace
{

// Holds a connection the server did not answer at once: a long poll waits for an event or its time, then
// asks the server again; a stream is stepped until it ends or the client leaves. Runs in the thread of
// the connection.
void hold_connection(
    const Server& server, const std::atomic<bool>& closing, Exchange& exchange, ServerResponse response)
{
    using steady     = std::chrono::steady_clock;
    const auto began = steady::now();
    const auto since = [&]
    {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - began);
        return static_cast<std::uint64_t>(elapsed.count());
    };
    const int fd = exchange.socket.fd();

    while (response.hold_ms != 0)
    {
        const auto until = steady::now() + std::chrono::milliseconds(response.hold_ms);
        while (!closing.load() && server.event_mark() == response.hold_mark)
        {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - steady::now());
            if (left.count() <= 0)
                break;
            if (!client_stays(fd, std::min(hold_step, left)))
                return;
        }
        if (closing.load())
            return;
        exchange.request.resumed   = true;
        exchange.request.waited_ms = since();
        response                   = server.handle(exchange.request);
    }
    if (!response.stream)
    {
        send_response(exchange.socket, response, exchange.pace);
        return;
    }
    if (!send_head(exchange.socket, response))
        return;
    String chunk;
    bool more = true;
    while (more && !closing.load())
    {
        chunk.clear();
        more = response.stream->step(since(), chunk);
        if (!chunk.empty() && !exchange.socket.write(std::span<const char>(chunk.data(), chunk.size())))
            return;
        if (more && !client_stays(fd, hold_step))
            return;
    }
}

// Holds the connection in this thread, unless too many are held already (the client gets a 429).
bool hold(ListenerState& state, std::unique_ptr<Exchange> exchange, ServerResponse response)
{
    if (state.held.fetch_add(1) >= max_held)
    {
        state.held.fetch_sub(1);
        send_response(exchange->socket,
            problem_response(429, Code::slow_down, "Too many connections are held open; try again later."));
        return false;
    }
    hold_connection(*state.server, state.closing, *exchange, std::move(response));
    state.held.fetch_sub(1);
    return true;
}

bool answer(ListenerState& state, int connection);

// Answers the connection past `max_connections` at once, without reading it.
void turn_away(int connection)
{
    http1::TcpSocket socket(connection);
    ServerResponse response = problem_response(
        429, Code::slow_down, "This server is serving as many connections as it takes; try again.");
    response.headers.set("Retry-After", "1");
    send_response(socket, response);
}

} // namespace

HttpListener::HttpListener(const Server& server, const ListenOptions& options, int fd, std::uint16_t port)
    : state_(std::make_shared<ListenerState>())
    , timeout_(options.timeout)
    , fd_(fd)
    , port_(port)
{
    state_->server          = &server;
    state_->deadline        = options.deadline;
    state_->min_rate        = options.min_rate;
    state_->max_body        = options.max_body;
    state_->max_stream      = options.max_stream;
    state_->max_connections = std::max<std::size_t>(options.max_connections, 1);
}

HttpListener::HttpListener(HttpListener&& other) noexcept
    : state_(std::move(other.state_))
    , timeout_(other.timeout_)
    , fd_(std::exchange(other.fd_, -1))
    , port_(other.port_)
{
}

HttpListener& HttpListener::operator=(HttpListener&& other) noexcept
{
    std::swap(state_, other.state_);
    std::swap(timeout_, other.timeout_);
    std::swap(fd_, other.fd_);
    std::swap(port_, other.port_);
    return *this;
}

HttpListener::~HttpListener()
{
    // The connections served end with the listener
    if (state_)
        state_->close();
    if (fd_ >= 0)
        ::close(fd_);
}

Result<HttpListener> HttpListener::listen(const Server& server, const ListenOptions& options)
{
    addrinfo hints {};
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV;
    std::array<char, 8> port_text {};
    std::to_chars(port_text.data(), port_text.data() + port_text.size() - 1, options.port);
    const std::string host(options.host);
    addrinfo* found = nullptr;
    if (::getaddrinfo(host.c_str(), port_text.data(), &hints, &found) != 0 || found == nullptr)
        return fail(Category::usage, "the address to listen on is not an address");
    int fd = -1;
    for (const addrinfo* at = found; at != nullptr && fd < 0; at = at->ai_next)
    {
        const int candidate = ::socket(at->ai_family, at->ai_socktype, at->ai_protocol);
        if (candidate < 0)
            continue;
        const int one = 1;
        ::setsockopt(candidate, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (::bind(candidate, at->ai_addr, at->ai_addrlen) == 0 && ::listen(candidate, listen_backlog) == 0)
            fd = candidate;
        else
            ::close(candidate);
    }
    ::freeaddrinfo(found);
    if (fd < 0)
        return fail(Category::transport, "cannot listen on that address and port");
    sockaddr_storage bound {};
    socklen_t length   = sizeof bound;
    std::uint16_t port = options.port;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length) == 0)
    {
        if (bound.ss_family == AF_INET)
            port = ntohs(reinterpret_cast<const sockaddr_in*>(&bound)->sin_port);
        else if (bound.ss_family == AF_INET6)
            port = ntohs(reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
    }
    return HttpListener(server, options, fd, port);
}

Result<bool> HttpListener::serve_one(std::chrono::milliseconds wait)
{
    pollfd watched {};
    watched.fd     = fd_;
    watched.events = POLLIN;
    int ready      = 0;
    do
        ready = ::poll(&watched, 1, static_cast<int>(wait.count()));
    while (ready < 0 && errno == EINTR);
    if (ready < 0)
        return fail(Category::transport, "waiting for a connection failed");
    if (ready == 0)
        return false;
    const int connection = ::accept(fd_, nullptr, nullptr);
    if (connection < 0)
        return false; // the client gave up between the poll and the accept
    set_timeouts(connection, timeout_);
    // The connection is read and answered by a thread of its own: a client that is slow, or silent, holds
    // nobody else back, and the listener is at the next accept at once
    if (state_->reap() >= state_->max_connections)
    {
        turn_away(connection);
        return true;
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    std::thread worker(
        [state = state_, connection, done]()
        {
            std::ignore = answer(*state, connection);
            done->store(true);
        });
    const std::scoped_lock lock(state_->mutex);
    state_->entries.push_back({ std::move(worker), done });
    return true;
}

void HttpListener::serve(const std::atomic<bool>& stop)
{
    while (!stop.load())
    {
        if (!serve_one(std::chrono::milliseconds(100)))
            return;
    }
}

namespace
{

bool answer(ListenerState& state, int connection)
{
    // On the heap: a request the server holds is answered later, from views into this
    auto exchange            = std::make_unique<Exchange>(connection);
    http1::TcpSocket& socket = exchange->socket;
    const auto refuse        = [&](std::uint16_t status, Code code, std::string_view why)
    {
        send_response(socket, problem_response(status, code, why));
        return false;
    };

    // The head: up to the empty line. The whole request must come within the deadline, whatever the pace
    const auto deadline = std::chrono::steady_clock::now() + state.deadline;
    const auto receive  = [&](std::span<char> into) -> std::optional<std::size_t>
    {
        if (!wait_readable(connection, state.closing, deadline))
            return std::nullopt;
        const auto got = socket.read(into);
        if (!got || *got == 0)
            return std::nullopt;
        return *got;
    };
    std::string buffer;
    std::size_t end_of_head = std::string::npos;
    std::array<char, 8192> chunk {};
    while ((end_of_head = buffer.find("\r\n\r\n")) == std::string::npos)
    {
        if (buffer.size() > max_head)
            return refuse(400, Code::bad_request, "The request's head is too long.");
        const auto got = receive(chunk);
        if (!got)
            return false; // the client left, or stalled, or took too long
        buffer.append(chunk.data(), *got);
    }

    // The request line, then the headers; the body is what came after
    exchange->head_text.assign(buffer, 0, end_of_head);
    exchange->body.assign(buffer, end_of_head + 4, std::string::npos);
    std::string& body = exchange->body;
    const std::string_view head(exchange->head_text);
    const std::size_t line_end    = head.find("\r\n");
    const std::string_view line   = head.substr(0, line_end);
    const std::size_t first_space = line.find(' ');
    const std::size_t second_space
        = first_space == std::string_view::npos ? first_space : line.find(' ', first_space + 1);
    if (second_space == std::string_view::npos || !line.substr(second_space + 1).starts_with("HTTP/1."))
        return refuse(400, Code::bad_request, "Not an HTTP/1 request.");
    const std::string_view method = line.substr(0, first_space);
    const std::string_view target = line.substr(first_space + 1, second_space - first_space - 1);
    if (method.empty() || !std::ranges::all_of(method, [](char c) { return c >= 'A' && c <= 'Z'; }))
        return refuse(400, Code::bad_request, "Not an HTTP method.");

    std::vector<Header>& headers = exchange->headers;
    std::size_t at               = line_end == std::string_view::npos ? head.size() : line_end + 2;
    std::optional<std::uint64_t> content_length;
    bool chunked = false;
    bool expect  = false;
    while (at < head.size())
    {
        const std::size_t next      = std::min(head.find("\r\n", at), head.size());
        const std::string_view text = head.substr(at, next - at);
        at                          = next + 2;
        const std::size_t colon     = text.find(':');
        if (colon == std::string_view::npos || colon == 0 || headers.size() >= max_headers)
            return refuse(400, Code::bad_request, "A malformed header.");
        const std::string_view name  = text.substr(0, colon);
        const std::string_view value = trim(text.substr(colon + 1));
        if (name.find_first_of(" \t") != std::string_view::npos)
            return refuse(400, Code::bad_request, "A malformed header name.");
        if (same_name(name, "Content-Length"))
        {
            std::uint64_t length = 0;
            const auto parsed    = std::from_chars(value.data(), value.data() + value.size(), length);
            if (value.empty() || parsed.ec != std::errc {} || parsed.ptr != value.data() + value.size()
                || (content_length && *content_length != length))
                return refuse(400, Code::bad_request, "A malformed Content-Length.");
            content_length = length;
        }
        else if (same_name(name, "Transfer-Encoding"))
            chunked = true;
        else if (same_name(name, "Expect") && same_name(value, "100-continue"))
            expect = true;
        headers.push_back({ name, value });
    }
    if (chunked)
        return refuse(400, Code::bad_request, "A request body of unknown length is not taken here.");
    const std::uint64_t body_size = content_length.value_or(0);
    const bool streamed           = body_size > state.max_body;
    if (streamed && body_size > state.max_stream)
        return refuse(413, Code::too_large, "That body is larger than this server takes.");

    // The body: what came with the head, then the rest
    constexpr std::string_view go_on = "HTTP/1.1 100 Continue\r\n\r\n";
    if (expect && body.size() < body_size)
        std::ignore = socket.write(std::span<const char>(go_on.data(), go_on.size()));
    // A streamed body stays on the connection, but for what came with the head
    while (!streamed && body.size() < body_size)
    {
        const auto got = receive(chunk);
        if (!got)
            return false;
        body.append(chunk.data(), *got);
    }
    body.resize(static_cast<std::size_t>(std::min<std::uint64_t>(body.size(), body_size)));
    exchange->pace = Pace { state.deadline, state.min_rate };
    SocketBody source(socket, body, exchange->pace.until(body_size));

    auto parsed = parse_target(target);
    if (!parsed)
        return refuse(400, Code::bad_request, "The request target is not a path this server can read.");
    exchange->parsed = std::move(*parsed);
    exchange->query.reserve(exchange->parsed.query.size());
    for (const auto& [name, value] : exchange->parsed.query)
        exchange->query.push_back({ name, value });
    exchange->remote = peer_address(connection);

    ServerRequest& request = exchange->request;
    request.method         = method;
    request.path           = exchange->parsed.path;
    request.query          = exchange->query;
    request.headers        = headers;
    if (streamed)
    {
        request.stream        = &source;
        request.stream_length = body_size;
    }
    else
    {
        request.body = std::as_bytes(std::span(body.data(), body.size()));
    }
    request.scheme          = "http";
    request.target          = target;
    request.remote          = exchange->remote;
    ServerResponse response = state.server->handle(request);
    if (!response.stream && response.hold_ms == 0)
    {
        send_response(socket, response, exchange->pace);
        return true;
    }
    return hold(state, std::move(exchange), std::move(response));
}

} // namespace

} // namespace lantern::posix
