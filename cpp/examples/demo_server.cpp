// The server core over a small fictional library, for a look and for the
// conformance run:
//
//     lantern_demo_server [port] [--private] [--no-encrypted-saves] [--state DIR]
//                         [--discovery-port N] [--dnssd-port N] [--mdns]
//     python3 spec/conformance/run.py http://127.0.0.1:PORT/ --origin https://app.example.org
//
// It serves the library (Lantern Core: the handshake, the apps, what a
// device is missing, the files, with its changes and sections, its titles
// with their images, its homebrew and its cheat sets) to anyone, takes cheat
// sets from a token with the scope cheats.write, keeps save backups (also
// encrypted ones) in memory for the accounts with the scope saves, keeps the
// requests for games of the accounts with the scope requests, keeps their
// sync data (wishes and what a console has installed, § 20) in memory for the
// scopes sync.read and sync.write, gives grants for peers (§ 19.3), tells what
// changes as events (a stream and the long poll of `changes`, § 18), gives the
// chunk indexes of its large files (differential updates, § 22), and pairs
// devices: the accounts of demo_accounts.hpp, a token bound to a key, signed
// requests, invitations. An account with the scope admin runs the
// administration API: accounts, devices, pairings, invitations, requests.
// `--private` asks for a token on the library; `--no-encrypted-saves` keeps
// no backup encrypted on the device (a 400, § 9.4). `--state DIR` keeps the accounts, the requests, the
// sync data, the journal of events and the secret of the cursors in files of DIR, so that a restart finds
// them (persist.hpp): the demo accounts are made the first time only. Plain HTTP on 127.0.0.1; it
// prints its URL and serves until it is stopped. No port, or 0: a free one.
//
// It announces itself (announce.hpp) when asked: `--discovery-port N` answers the datagram of § 4.1 on UDP N
// (47115 is the protocol's), `--dnssd-port N` answers DNS-SD questions on UDP N, on loopback, advertising
// 127.0.0.1 (a test asks it by its own address), and `--mdns` joins the multicast group on port 5353 and
// advertises the device's local IPv4 and IPv6 addresses (on ff02::fb too, when the host has IPv6), as a
// server on a LAN does (which needs a network).
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <lantern/lantern.hpp>

#include "demo_accounts.hpp"
#include "demo_library.hpp"
#include "posix_blobs.hpp"
#include "posix_system.hpp"
#include "server_posix.hpp"

namespace
{

std::atomic<bool> stop { false };

extern "C" void on_signal(int /*signal*/)
{
    stop.store(true);
}

int report(const lantern::Error& error)
{
    std::fprintf(
        stderr, "demo server: %.*s\n", static_cast<int>(error.detail().size()), error.detail().data());
    return 1;
}

} // namespace

int main(int argc, char** argv)
{
    unsigned port   = 0;
    bool is_private = false;
    bool encrypted  = true;
    std::string state_dir;
    long discovery_port = -1;
    long dnssd_port     = -1;
    bool mdns           = false;
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view flag(argv[i]);
        if ((flag == "--discovery-port" || flag == "--dnssd-port") && i + 1 < argc)
        {
            char* number = nullptr;
            const long n = std::strtol(argv[i + 1], &number, 10);
            if (number == argv[i + 1] || *number != '\0' || n < 0 || n > 65535)
            {
                std::fprintf(
                    stderr, "demo server: %.*s takes a port\n", static_cast<int>(flag.size()), flag.data());
                return 2;
            }
            (flag == "--discovery-port" ? discovery_port : dnssd_port) = n;
            ++i;
            continue;
        }
        if (flag == "--mdns")
        {
            mdns = true;
            continue;
        }
        if (std::string_view(argv[i]) == "--state" && i + 1 < argc)
        {
            state_dir = argv[++i];
            continue;
        }
        if (std::string_view(argv[i]) == "--private")
        {
            is_private = true;
            continue;
        }
        if (std::string_view(argv[i]) == "--no-encrypted-saves")
        {
            encrypted = false;
            continue;
        }
        char* end    = nullptr;
        const long n = std::strtol(argv[i], &end, 10);
        if (end == argv[i] || *end != '\0' || n < 0 || n > 65535)
        {
            std::fprintf(stderr,
                "usage: lantern_demo_server [port] [--private] [--no-encrypted-saves] [--state DIR] "
                "[--discovery-port N] [--dnssd-port N] [--mdns]\n");
            return 2;
        }
        port = static_cast<unsigned>(n);
    }

    // The mirror (§ 19.2): a second server of the same files, with no token, on a port of its own; the
    // library announces it for the android app, and the conformance run reads the bytes there
    lantern::posix::SystemRandom random;
    lantern::SystemClock clock;
    lantern::MemoryLibrary mirror_library(lantern::demo::base);
    if (auto filled = lantern::demo::fill(mirror_library); !filled)
        return report(filled.error());
    lantern::ServerOptions mirror_options;
    mirror_options.uid    = lantern::demo::uid;
    mirror_options.name   = "Demo mirror";
    mirror_options.base   = lantern::demo::base;
    mirror_options.scheme = "http";
    auto mirror_server    = lantern::Server::create(mirror_library, mirror_options, random, clock);
    if (!mirror_server)
        return report(mirror_server.error());
    lantern::posix::ListenOptions mirror_listen;
    auto mirror_listener = lantern::posix::HttpListener::listen(*mirror_server, mirror_listen);
    if (!mirror_listener)
        return report(mirror_listener.error());
    std::string mirror_url;
    {
        auto listed = mirror_library.apps(lantern::AppsFilter {}, lantern::Allocator {});
        if (!listed)
            return report(listed.error());
        for (const lantern::App& app : *listed)
        {
            if (app.platform == "android")
                mirror_url
                    = "http://127.0.0.1:" + std::to_string(mirror_listener->port()) + std::string(app.file);
        }
    }

    lantern::MemoryLibrary library(lantern::demo::base);
    if (auto filled = lantern::demo::fill(library, mirror_url); !filled)
        return report(filled.error());

    // Where the server keeps what must outlive a restart: nowhere, or the files of --state
    std::optional<lantern::posix::DirectoryBlobStore> blobs;
    std::unique_ptr<lantern::DurableAccountStore> durable_accounts;
    std::unique_ptr<lantern::DurableRequestStore> durable_requests;
    std::unique_ptr<lantern::DurableSyncStore> durable_sync;
    std::unique_ptr<lantern::DurableEventLog> event_log;
    lantern::MemoryAccountStore memory_accounts;
    lantern::MemoryRequestStore memory_requests;
    lantern::MemorySyncStore memory_sync(random);
    lantern::AccountStore* account_store = &memory_accounts;
    lantern::RequestStore* request_store = &memory_requests;
    lantern::SyncStore* sync_store       = &memory_sync;
    std::optional<std::array<std::uint8_t, 32>> secret;
    bool fresh_accounts = true;
    if (!state_dir.empty())
    {
        auto opened = lantern::posix::DirectoryBlobStore::open(state_dir);
        if (!opened)
            return report(opened.error());
        blobs.emplace(std::move(*opened));
        auto accounts_open = lantern::DurableAccountStore::open(*blobs);
        auto requests_open = lantern::DurableRequestStore::open(*blobs);
        auto sync_open     = lantern::DurableSyncStore::open(*blobs, random);
        auto kept_secret   = lantern::durable_secret(*blobs, "secret", random);
        if (!accounts_open || !requests_open || !sync_open || !kept_secret)
            return report(!accounts_open ? accounts_open.error()
                    : !requests_open     ? requests_open.error()
                    : !sync_open         ? sync_open.error()
                                         : kept_secret.error());
        durable_accounts = std::move(*accounts_open);
        durable_requests = std::move(*requests_open);
        durable_sync     = std::move(*sync_open);
        event_log        = std::make_unique<lantern::DurableEventLog>(*blobs);
        account_store    = durable_accounts.get();
        request_store    = durable_requests.get();
        sync_store       = durable_sync.get();
        secret           = kept_secret->secret;
        fresh_accounts   = durable_accounts->state() != lantern::DurableState::loaded;
    }
    if (fresh_accounts)
    {
        // The demo's accounts, made once: a durable store that has them keeps them
        auto& made = state_dir.empty() ? static_cast<lantern::MemoryAccountStore&>(memory_accounts)
                                       : static_cast<lantern::MemoryAccountStore&>(*durable_accounts);
        if (auto filled = lantern::demo::fill_accounts(made, clock.unix_seconds()); !filled)
            return report(filled.error());
    }

    lantern::MemorySaveStore saves;
    const std::array<std::string_view, 1> origins { lantern::demo::origin };
    lantern::ServerOptions options;
    options.uid              = lantern::demo::uid;
    options.name             = "Demo shelf";
    options.base             = lantern::demo::base;
    options.scheme           = "http";
    options.cors_origins     = origins;
    options.software_name    = "lantern-sdk C++ demo";
    options.software_version = "0.1";
    options.accounts         = account_store;
    options.require_auth     = is_private;
    options.saves            = &saves;
    options.requests         = request_store;
    options.sync             = sync_store;
    options.secret           = secret;
    options.event_log        = event_log.get();
    options.grant_seed       = lantern::demo::grant_seed();
    options.encrypted_saves  = encrypted;
    options.deltas           = true;
    // Events: a line on a stream every 5 seconds at least, which keeps the conformance run short
    options.events     = true;
    options.heartbeat  = 5;
    options.wait_limit = 30;
    auto server        = lantern::Server::create(library, options, random, clock);
    if (!server)
        return report(server.error());

    lantern::posix::ListenOptions listen;
    listen.port = static_cast<std::uint16_t>(port);
    // A cheat set is 1 MiB of text at most (§ 13), escaped in its JSON body
    listen.max_body = std::size_t { 3 } << 20U;
    // A save of up to save_limits.size is streamed to the store, never buffered
    listen.max_stream = options.save_limits.size;
    auto listener     = lantern::posix::HttpListener::listen(*server, listen);
    if (!listener)
        return report(listener.error());

    std::thread mirror_thread([&] { mirror_listener->serve(stop); });

    // The announcements: each a socket and a thread of its own, ended with `stop`
    const auto https_port = listener->port();
    lantern::Announced announced;
    announced.uid        = lantern::demo::uid;
    announced.name       = "Demo shelf";
    announced.base       = lantern::demo::base;
    announced.https_port = https_port;
    std::vector<std::thread> announcers;
    // A failure past this point ends the threads before it reports: a joinable std::thread must not be
    // destroyed
    const auto bail = [&](const lantern::Error& error)
    {
        stop.store(true);
        mirror_thread.join();
        for (std::thread& each : announcers)
            each.join();
        return report(error);
    };
    std::optional<lantern::posix::UdpServerSocket> datagram_socket;
    std::optional<lantern::posix::UdpServerSocket> dnssd_socket;
    std::optional<lantern::posix::UdpServerSocket> mdns_socket;
    std::optional<lantern::posix::UdpServerSocket> mdns_socket6;
    std::optional<lantern::DiscoveryResponder> datagram_responder;
    std::optional<lantern::DnssdResponder> dnssd_responder;
    std::optional<lantern::DnssdResponder> mdns_responder;
    if (discovery_port >= 0)
    {
        lantern::posix::UdpServerOptions udp;
        udp.address = "127.0.0.1";
        udp.port    = static_cast<std::uint16_t>(discovery_port);
        auto opened = lantern::posix::UdpServerSocket::open(udp);
        if (!opened)
            return bail(opened.error());
        datagram_socket.emplace(std::move(*opened));
        datagram_responder.emplace(announced);
        announcers.emplace_back(
            [&]
            {
                while (!stop.load())
                {
                    if (!datagram_responder->serve_once(*datagram_socket, std::chrono::milliseconds(100)))
                        return;
                }
            });
    }
    if (dnssd_port >= 0)
    {
        lantern::posix::UdpServerOptions udp;
        udp.address = "127.0.0.1";
        udp.port    = static_cast<std::uint16_t>(dnssd_port);
        auto opened = lantern::posix::UdpServerSocket::open(udp);
        if (!opened)
            return bail(opened.error());
        dnssd_socket.emplace(std::move(*opened));
        const std::array<std::string_view, 1> loopback { "127.0.0.1" };
        auto made = lantern::DnssdResponder::for_server(announced, loopback);
        if (!made)
            return bail(made.error());
        dnssd_responder.emplace(std::move(*made));
        // A test asks it by its own address, from a port that is not 5353: a one-shot question
        announcers.emplace_back(
            [&]
            {
                while (!stop.load())
                {
                    if (!dnssd_responder->serve_once(*dnssd_socket, std::chrono::milliseconds(100)))
                        return;
                }
            });
    }
    if (mdns)
    {
        const std::vector<std::string> own  = lantern::posix::local_ipv4_addresses();
        const std::vector<std::string> own6 = lantern::posix::local_ipv6_addresses();
        if (own.empty() && own6.empty())
            return bail(lantern::Error::make(lantern::Category::transport, "no local address to advertise"));
        // One socket for each family: IPv4's joins 224.0.0.251, IPv6's ff02::fb
        if (!own.empty())
        {
            lantern::posix::UdpServerOptions udp;
            udp.port       = 5353;
            udp.reuse      = true;
            udp.group      = "224.0.0.251";
            udp.interfaces = own;
            auto opened    = lantern::posix::UdpServerSocket::open(udp);
            if (!opened)
                return bail(opened.error());
            mdns_socket.emplace(std::move(*opened));
        }
        if (!own6.empty())
        {
            lantern::posix::UdpServerOptions udp;
            udp.address    = "::";
            udp.port       = 5353;
            udp.reuse      = true;
            udp.group      = "ff02::fb";
            udp.interfaces = own6;
            // A host whose IPv6 is not up is served on IPv4 alone, and says so
            if (auto opened = lantern::posix::UdpServerSocket::open(udp))
                mdns_socket6.emplace(std::move(*opened));
            else
                std::fprintf(stderr, "demo server: no IPv6 mDNS socket, IPv4 only\n");
        }
        if (!mdns_socket && !mdns_socket6)
            return bail(lantern::Error::make(lantern::Category::transport, "no mDNS socket"));
        std::vector<std::string> advertised = own;
        if (mdns_socket6)
            advertised.insert(advertised.end(), own6.begin(), own6.end());
        const std::vector<std::string_view> views(advertised.begin(), advertised.end());
        auto made = lantern::DnssdResponder::for_server(announced, views);
        if (!made)
            return bail(made.error());
        mdns_responder.emplace(std::move(*made));
        announcers.emplace_back(
            [&]
            {
                // The responder is one, so its sockets are served from this thread, in turns
                std::vector<lantern::posix::UdpServerSocket*> sockets;
                if (mdns_socket)
                    sockets.push_back(&*mdns_socket);
                if (mdns_socket6)
                    sockets.push_back(&*mdns_socket6);
                // The name is probed (on the first socket), then announced on each; the goodbye comes
                // when the server stops
                if (auto claimed = mdns_responder->claim(*sockets.front()); !claimed)
                    return (void)report(claimed.error());
                for (lantern::posix::UdpServerSocket* each : sockets)
                {
                    if (auto announced_now = mdns_responder->announce(*each); !announced_now)
                        return (void)report(announced_now.error());
                }
                bool serving = true;
                while (serving && !stop.load())
                {
                    for (lantern::posix::UdpServerSocket* each : sockets)
                        serving = serving && mdns_responder->serve_once(*each, std::chrono::milliseconds(50));
                }
                for (lantern::posix::UdpServerSocket* each : sockets)
                    (void)mdns_responder->stop(*each);
            });
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::printf("http://127.0.0.1:%u/\n", static_cast<unsigned>(listener->port()));
    std::fflush(stdout);
    listener->serve(stop);
    for (std::thread& each : announcers)
        each.join();
    mirror_thread.join();
    // The streams still open are told, then the listener ends them
    server->shutdown();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    return 0;
}
