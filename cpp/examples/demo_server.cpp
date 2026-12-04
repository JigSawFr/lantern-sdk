// The server core over a small fictional library, for a look and for the
// conformance run:
//
//     lantern_demo_server [port] [--private] [--no-encrypted-saves] [--state DIR]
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
    for (int i = 1; i < argc; ++i)
    {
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
                "usage: lantern_demo_server [port] [--private] [--no-encrypted-saves] [--state DIR]\n");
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
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::printf("http://127.0.0.1:%u/\n", static_cast<unsigned>(listener->port()));
    std::fflush(stdout);
    listener->serve(stop);
    mirror_thread.join();
    // The streams still open are told, then the listener ends them
    server->shutdown();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    return 0;
}
