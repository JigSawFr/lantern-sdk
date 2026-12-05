// The server's announcements (announce.hpp) over real UDP sockets on loopback, found by this library's own
// client: the datagram of § 4.1, and DNS-SD asked of the responder's own address, as one-shot queries are.
#include <doctest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <lantern/lantern.hpp>

#include "posix_system.hpp"

using namespace lantern;

namespace
{

constexpr std::string_view uid = "6f1c2a8e-0000-4000-8000-000000000003";

struct Found final : DiscoveryHandler
{
    std::vector<std::string> origins;
    std::vector<std::string> names;
    std::vector<std::string> bases;
    bool on_server(const DiscoveredServer& server) override
    {
        origins.emplace_back(server.origin);
        names.emplace_back(server.reply->name);
        bases.emplace_back(server.reply->base);
        return true;
    }
};

Announced announced()
{
    Announced out;
    out.uid        = uid;
    out.name       = "Loopback shelf";
    out.base       = "/api/lantern";
    out.https_port = 8443;
    return out;
}

} // namespace

TEST_CASE("announce: the datagram reply over a UDP socket, found by discover()")
{
    posix::UdpServerOptions listen;
    listen.address = "127.0.0.1";
    auto server    = posix::UdpServerSocket::open(listen);
    REQUIRE(server);
    DiscoveryResponder responder(announced());
    std::atomic<bool> stop { false };
    std::thread serving(
        [&]
        {
            while (!stop.load())
                (void)responder.serve_once(*server, std::chrono::milliseconds(20));
        });
    auto client = posix::UdpBroadcastSocket::open();
    REQUIRE(client);
    Found found;
    DiscoveryOptions options;
    options.address   = "127.0.0.1";
    options.port      = server->port();
    options.wait      = std::chrono::milliseconds(400);
    options.attempts  = 3;
    const auto result = discover(*client, options, found);
    stop.store(true);
    serving.join();
    REQUIRE(result);
    REQUIRE(found.origins.size() == 1); // three requests, one server
    CHECK(found.origins[0] == "https://127.0.0.1:8443");
    CHECK(found.names[0] == "Loopback shelf");
    CHECK(found.bases[0] == "/api/lantern");
}

TEST_CASE("announce: DNS-SD over a UDP socket, found by browse_dnssd()")
{
    posix::UdpServerOptions listen;
    listen.address = "127.0.0.1";
    auto server    = posix::UdpServerSocket::open(listen);
    REQUIRE(server);
    const std::array<std::string_view, 1> addresses { "127.0.0.1" };
    auto responder = DnssdResponder::for_server(announced(), addresses, "loopback");
    REQUIRE(responder);
    std::atomic<bool> stop { false };
    std::thread serving(
        [&]
        {
            while (!stop.load())
                (void)responder->serve_once(*server, std::chrono::milliseconds(20));
        });
    auto client = posix::UdpBroadcastSocket::open();
    REQUIRE(client);
    Found found;
    DnssdOptions options;
    options.address   = "127.0.0.1";
    options.port      = server->port();
    options.wait      = std::chrono::milliseconds(600);
    const auto result = browse_dnssd(*client, options, found);
    stop.store(true);
    serving.join();
    REQUIRE(result);
    REQUIRE(found.origins.size() == 1);
    CHECK(found.origins[0] == "https://127.0.0.1:8443");
    CHECK(found.names[0] == "Loopback shelf");
    CHECK(found.bases[0] == "/api/lantern");
}

TEST_CASE("announce: local_ipv4_addresses lists only addresses of local networks, never loopback")
{
    for (const std::string& address : posix::local_ipv4_addresses())
    {
        CHECK_MESSAGE(is_local_address(address), address);
        CHECK(address.rfind("127.", 0) != 0);
    }
}

TEST_CASE("announce: DNS-SD over an IPv6 UDP socket, found by browse_dnssd()")
{
    posix::UdpServerOptions listen;
    listen.address = "::1";
    auto server    = posix::UdpServerSocket::open(listen);
    if (!server)
    {
        MESSAGE("no IPv6 loopback on this host: the test is skipped");
        return;
    }
    CHECK(server->is_ipv6());
    const std::array<std::string_view, 1> addresses { "::1" };
    auto responder = DnssdResponder::for_server(announced(), addresses, "loopback");
    REQUIRE(responder);
    std::atomic<bool> stop { false };
    std::thread serving(
        [&]
        {
            while (!stop.load())
                (void)responder->serve_once(*server, std::chrono::milliseconds(20));
        });
    // The browse's socket is an IPv6 one of a port of its own, no group
    posix::UdpServerOptions own;
    own.address = "::";
    auto client = posix::UdpServerSocket::open(own);
    REQUIRE(client);
    Found found;
    DnssdOptions options;
    options.address    = "::1";
    options.port       = server->port();
    options.wait       = std::chrono::milliseconds(600);
    options.ip_version = DnssdIpVersion::v6;
    const auto result  = browse_dnssd(*client, options, found);
    stop.store(true);
    serving.join();
    REQUIRE(result);
    REQUIRE(found.origins.size() == 1);
    CHECK(found.origins[0] == "https://[::1]:8443");
    CHECK(found.names[0] == "Loopback shelf");
}

TEST_CASE("announce: local_ipv6_addresses lists only addresses of local networks, never loopback")
{
    for (const std::string& address : posix::local_ipv6_addresses())
    {
        CHECK_MESSAGE(is_local_address(address), address);
        CHECK(address != "::1");
        // A link-local address comes with the zone of its interface
        if (address.rfind("fe80", 0) == 0)
            CHECK_MESSAGE(address.contains('%'), address);
    }
}

TEST_CASE("announce: an IPv4 socket is not an IPv6 one, and a bad IPv6 option is refused")
{
    posix::UdpServerOptions v4;
    v4.address   = "127.0.0.1";
    auto socket4 = posix::UdpServerSocket::open(v4);
    REQUIRE(socket4);
    CHECK_FALSE(socket4->is_ipv6());
    const std::array<std::byte, 1> byte {};
    // An IPv4 socket does not take an IPv6 address, and an IPv6 one does not take IPv4's
    CHECK_FALSE(socket4->send_to("::1", 9, byte));
    posix::UdpServerOptions bad;
    bad.address = "::1";
    bad.group   = "224.0.0.251";
    CHECK_FALSE(posix::UdpServerSocket::open(bad)); // an IPv4 group on an IPv6 socket
    bad.group = "ff02::fb";
    bad.interfaces.emplace_back("no-such-interface0");
    CHECK_FALSE(posix::UdpServerSocket::open(bad));
}
