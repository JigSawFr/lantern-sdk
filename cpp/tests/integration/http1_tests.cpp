// The HTTP/1.1 reader of adapters/http1, over a stream that answers with fixed bytes: a Transfer-Encoding
// list is read by its last coding (RFC 9112 6.1), and a coding the reader cannot undo is refused.
#include <doctest.h>

#include <algorithm>
#include <span>
#include <string>
#include <string_view>

#include <lantern/lantern.hpp>

#include "http1.hpp"

using namespace lantern;

namespace
{

class CannedStream final : public http1::Stream
{
  public:
    explicit CannedStream(std::string answer)
        : answer_(std::move(answer))
    {
    }

    Result<void> write(std::span<const char>) override { return {}; }

    Result<std::size_t> read(std::span<char> buffer) override
    {
        const std::size_t n = std::min(buffer.size(), answer_.size() - at_);
        std::copy_n(answer_.data() + at_, n, buffer.data());
        at_ += n;
        return n;
    }

  private:
    std::string answer_;
    std::size_t at_ = 0;
};

class Collect final : public ResponseHandler
{
  public:
    std::string body;
    bool on_status(std::uint16_t) override { return true; }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte> bytes) override
    {
        body.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return true;
    }
};

Result<void> run(std::string answer, Collect& out)
{
    CannedStream stream(std::move(answer));
    const auto url = split_url("http://127.0.0.1:1/x");
    REQUIRE(url);
    Request request;
    request.url = "http://127.0.0.1:1/x";
    return http1::exchange(stream, *url, request, out);
}

constexpr std::string_view head = "HTTP/1.1 200 OK\r\n";

} // namespace

TEST_CASE("http1: chunked as the last coding of a list is chunked")
{
    Collect out;
    const std::string answer
        = std::string(head) + "Transfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    CHECK(run(answer, out));
    CHECK(out.body == "abc");
}

TEST_CASE("http1: a coding the reader cannot undo, or chunked not last, is refused")
{
    for (const char* coding : { "gzip", "chunked, gzip", "br, chunked, zstd" })
    {
        Collect out;
        const std::string answer
            = std::string(head) + "Transfer-Encoding: " + coding + "\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        const auto done = run(answer, out);
        CHECK_FALSE(done);
        CHECK(out.body.empty());
    }
}
