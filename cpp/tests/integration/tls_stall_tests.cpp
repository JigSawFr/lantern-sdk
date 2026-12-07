// A server that finishes the TLS handshake and then stops reading: a send that cannot go ends at the
// adapter's timeout, as a transport error, instead of waiting for ever (SO_SNDTIMEO's EAGAIN is not
// "try again" here). The server is tls_stall_server.py; the test is skipped without python3 and openssl.
#include <doctest.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <lantern/lantern.hpp>

#include "mbedtls_transport.hpp"
#include "posix_system.hpp"

using namespace lantern;

namespace
{

class Discard final : public ResponseHandler
{
  public:
    bool on_status(std::uint16_t) override { return true; }
    bool on_header(std::string_view, std::string_view) override { return true; }
    bool on_body(std::span<const std::byte>) override { return true; }
};

} // namespace

TEST_CASE("tls: a send to a server that stopped reading ends at the timeout")
{
    const char* script = std::getenv("LANTERN_TEST_STALL_SERVER");
    if (script == nullptr)
        return; // not run through ctest
    const std::string command = std::string("python3 ") + script + " --hold 8";
    FILE* server              = ::popen(command.c_str(), "r");
    REQUIRE(server != nullptr);
    char line[64] {};
    REQUIRE(std::fgets(line, sizeof line, server) != nullptr);
    const std::string url = "https://127.0.0.1:" + std::to_string(std::atoi(line)) + "/upload";

    posix::SystemRandom random;
    ServerTrust trust;
    trust.allow_unverified();
    mbedtls::Options options;
    options.random  = &random;
    options.trust   = &trust;
    options.timeout = std::chrono::milliseconds(1000);
    auto transport  = mbedtls::MbedTlsTransport::create(options);
    REQUIRE(transport);

    const std::vector<std::byte> body(64U * 1024U * 1024U, std::byte { 0x61 });
    Request request;
    request.method = Method::post;
    request.url    = url;
    request.body   = body;
    Discard out;
    const auto started = std::chrono::steady_clock::now();
    const auto sent    = transport->send(request, out);
    const auto took    = std::chrono::steady_clock::now() - started;
    ::pclose(server);
    REQUIRE_FALSE(sent);
    CHECK(sent.error().category() == Category::transport);
    CHECK(took < std::chrono::seconds(5));
}
